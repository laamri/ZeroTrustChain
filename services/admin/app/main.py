"""Coordinator public-key directory. Run as an HTTPS-only application factory."""
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse
from ztc_auth import ProblemError, install_error_handlers, problem_response

from .config import Settings, load_settings
from .directory.adapters import BesuOrganizationRegistry, HttpAdmissionSource, LocalAdmissionSource
from .directory.enrollment import GatewayEnrollmentService
from .directory.domain import KID, ORG, utc_now
from .directory.service import DirectoryService
from .directory.store import DirectoryStore
from .membership import routes as membership_routes
from .membership.config import MembershipSettings, load_membership_settings
from .membership.ledger import HttpLedger, ManifestChain
from .membership.service import MembershipService
from .membership.suspension import OrgStatusService

MAX_BODY = 16384
SECURITY_HEADERS = {"authorization", "idempotency-key", "cti-share-org", "cti-share-kid", "cti-share-date",
                    "cti-share-nonce", "cti-share-content-sha256", "cti-share-signature"}


def create_app(settings: Settings | None = None, *, admissions=None, registry=None, clock=utc_now,
               membership: MembershipSettings | None = None, ledger=None, chain=None):
    """Dependency injection is for tests; environment factory always builds real adapters."""
    settings = settings or load_settings()
    membership = membership or load_membership_settings(settings.database.parent)
    store = DirectoryStore(settings.database)
    registry = registry if registry is not None else BesuOrganizationRegistry(settings)
    membership_service = MembershipService(
        membership, settings.coordinator_org_id, settings.contracts, clock, registry=registry,
        chain=chain if chain is not None else ManifestChain(settings.chain_id, settings.manifest_file),
        ledger=ledger if ledger is not None else HttpLedger.from_settings(membership))
    source = admissions if admissions is not None else (
        HttpAdmissionSource(settings) if settings.admission_url else LocalAdmissionSource(membership_service, store))
    service = DirectoryService(settings, store, source, registry, clock)
    app = FastAPI(title="Public key directory", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.directory = service
    install_error_handlers(app)

    @app.middleware("http")
    async def transport(request, call_next):
        if request.url.path.startswith("/api/"):
            if request.scope["scheme"] != "https":
                return problem_response("UNAUTHENTICATED", "HTTPS required.")
            names = [k.decode("latin-1").lower() for k, _ in request.scope["headers"]]
            if any(names.count(name) > 1 for name in SECURITY_HEADERS):
                return problem_response("UNAUTHENTICATED")
            # Don't read credentials/body before enforcing actual ASGI transport security.
            length = request.headers.get("content-length")
            try:
                if length is not None and (int(length) < 0 or int(length) > MAX_BODY):
                    return problem_response("PAYLOAD_TOO_LARGE")
            except ValueError:
                return problem_response("VALIDATION_FAILED")
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    async def context(request):
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY:
                raise ProblemError("PAYLOAD_TOO_LARGE")
            body.extend(chunk)
        raw_path = request.scope.get("raw_path", request.url.path.encode()).decode("ascii")
        if request.scope["query_string"]:
            raw_path += "?" + request.scope["query_string"].decode("ascii")
        headers = dict(request.headers)
        # Blocking network/SQLite operations execute in Starlette's thread pool.
        from starlette.concurrency import run_in_threadpool
        approved = await run_in_threadpool(service.authenticate, request.method, raw_path, headers, bytes(body))
        return approved, raw_path, headers, bytes(body)

    @app.get("/internal/admin/health")
    def health():
        return {"service": "admin", "status": "ok"}

    @app.post("/api/v1/directory/organizations/{org_id}/encryption-keys")
    async def declare(org_id: str, request: Request):
        if not ORG.fullmatch(org_id):
            raise ProblemError("VALIDATION_FAILED")
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
            raise ProblemError("VALIDATION_FAILED")
        actor, target, headers, body = await context(request)
        from starlette.concurrency import run_in_threadpool
        entry, replay = await run_in_threadpool(service.declare, actor, org_id, target, headers, body)
        location = f"/api/v1/directory/organizations/{org_id}/encryption-keys/{entry['kid']}"
        return JSONResponse(entry, status_code=201, headers={"Location": location,
                            "Idempotency-Replayed": str(replay).lower()})

    @app.get("/api/v1/directory/organizations/{org_id}/encryption-keys/{kid}")
    async def read(org_id: str, kid: str, request: Request):
        if not ORG.fullmatch(org_id) or not KID.fullmatch(kid):
            raise ProblemError("VALIDATION_FAILED")
        actor, _, _, body = await context(request)
        if body:
            raise ProblemError("VALIDATION_FAILED")
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(service.read, actor, org_id, kid)

    @app.get("/api/v1/directory/organizations")
    async def directory_list(request: Request):
        actor, _, _, body = await context(request)
        if body:
            raise ProblemError("VALIDATION_FAILED")
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(service.listing, actor, app.state.membership.profile)

    @app.get("/api/v1/directory/organizations/{org_id}")
    async def directory_entry(org_id: str, request: Request):
        if not ORG.fullmatch(org_id):
            raise ProblemError("VALIDATION_FAILED")
        actor, _, _, body = await context(request)
        if body:
            raise ProblemError("VALIDATION_FAILED")
        from starlette.concurrency import run_in_threadpool
        return await run_in_threadpool(service.entry, actor, org_id, app.state.membership.profile)

    # Demandes d'adhésion (US-014) : module séparé, même service admin et même transport HTTPS.
    app.state.membership = membership_service
    app.state.gateway_enrollment = GatewayEnrollmentService(membership_service, store, registry, clock)
    app.state.org_status = OrgStatusService(membership_service)  # US-035
    membership_routes.register(app, app.state.membership, app.state.org_status)

    return app
