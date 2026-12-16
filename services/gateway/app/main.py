"""Passerelle d'une organisation : session (US-008), contrôle d'accès et relais (US-009).

Routes propres (Docs/contracts/v1/openapi/gateway.openapi.yaml) :
- POST /api/v1/auth/login    anonyme : ouvre une session (cookie __Host-cti_session)
- POST /api/v1/auth/logout   session : révoque la session côté serveur
- GET  /api/v1/auth/session  session : utilisateur, organisation et rôle courants
- /api/v1/auth/users, /api/v1/auth/activations : collaborateurs (US-016, app/collaborators.py)
- GET  /internal/gateway/health

Relais : /api/v1/cti/*, /api/v1/sharing/*, /api/v1/chain/* vers les services de la même
organisation, avec un jeton de service court (Ed25519) portant l'utilisateur, l'organisation
et le rôle de la session. Le cookie et tout en-tête Authorization du client sont retirés.

Chez le coordinateur (ADMIN_URL défini), /api/v1/admin/* est relayé au service admin en HTTPS
(US-014). Les routes anonymes du contrat (dépôt et suivi d'une demande d'adhésion) partent sans
jeton de service ; seul le suivi transmet l'en-tête Authorization du client, qui porte le jeton
de suivi de la demande et n'est lu que par le service admin.

Le middleware partagé `ztc_auth` applique la matrice des rôles : refus par défaut, rôles
de la passerelle vérifiés ici, rôles des services vérifiés par chaque service.
"""
import logging
import ssl
import time
from typing import Annotated
from typing import Literal
from uuid import UUID

import httpx
from fastapi import Depends, FastAPI, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from ztc_auth import (
    Principal,
    ProblemError,
    ServiceTokenIssuer,
    current_principal,
    install_authz,
    load_or_create_signing_key,
)

from app import passwords
from app.audit import AuditMiddleware, AuditStore
from app.collaborators import install_collaborators
from app.config import SERVICE_NAME, Settings, load_settings
from app.keys import load_or_create_session_key
from app.ratelimit import LoginRateLimiter
from app.sessions import COOKIE_NAME, SessionManager
from app.store import Store
from ztc_auth.observability import install_observability, trace_headers

HEALTH_PATH = "/internal/gateway/health"
AUTH_PREFIX = "/api/v1/auth"
INVALID_CREDENTIALS = "Identifiants invalides ou compte inactif."
RELAY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
# En-têtes du client transmis au service ; tout le reste (Cookie, Authorization, X-Org-Id…) est retiré.
FORWARD_REQUEST_HEADERS = ("content-type", "accept", "idempotency-key", "if-match", "if-none-match")
FORWARD_RESPONSE_HEADERS = ("content-type", "retry-after", "location", "etag", "x-correlation-id", "idempotency-replayed", "x-trace-id")
# Modes du middleware : la passerelle applique ses rôles, les services appliquent les leurs.
MODES = {"gateway": "authorize", "cti": "authenticate", "sharing": "authenticate", "blockchain": "authenticate",
         "admin": "authenticate"}
RELAYED_PREFIXES = {"cti": ("/api/",), "sharing": ("/api/",), "blockchain": ("/api/",), "admin": ("/api/v1/admin/",)}
# Seules routes relayées qui transmettent l'Authorization du client : le jeton de suivi d'une demande d'adhésion
# (suivi, défi et preuve de contrôle du compte, US-014 et US-015).
CLIENT_BEARER_OPERATIONS = frozenset({"getMembershipRequestStatus", "requestAccountChallenge", "submitAccountProof"})
# US-020 : seule opération qui reçoit, en plus du jeton du service visé, un jeton aud=ztc:admin pour l'utilisateur
# connecté. Le service sharing le joint à sa requête signée vers l'annuaire du coordinateur, qui vérifie le rôle
# org_admin avec la clé publique de passerelle approuvée à l'admission. Jamais émis pour une autre route.
ADMIN_DELEGATION_OPERATIONS = frozenset({"declareOwnEncryptionKey"})
ADMIN_DELEGATION_HEADER = "X-ZTC-Admin-Delegation"

log = logging.getLogger("ztc.gateway")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=passwords.PASSWORD_MIN, max_length=passwords.PASSWORD_MAX)


class AuditQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=50, ge=1, le=100)
    before: int | None = Field(default=None, ge=1, le=9223372036854775807)
    action: str | None = Field(default=None, min_length=1, max_length=80, pattern=r"^[a-zA-Z][a-zA-Z0-9]*$")
    outcome: Literal["started", "succeeded", "accepted", "denied", "failed"] | None = None
    user_id: UUID | None = None


def client_key(request: Request) -> str:
    # X-Real-IP est posé par le point d'entrée Nginx (le service n'est joignable que par le réseau interne).
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "inconnu")


def create_app(settings: Settings | None = None, *, upstream_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # httpx INFO includes the full upstream URL/query, which is not audit metadata.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    store = Store(settings.data_dir / "gateway.sqlite3")
    sessions = SessionManager(settings, store, load_or_create_session_key(settings.data_dir))
    limiter = LoginRateLimiter(settings, store)
    issuer = ServiceTokenIssuer(
        load_or_create_signing_key(settings.data_dir / "keys" / "service-token-ed25519.key", settings.public_key_dir),
        settings.org_slug,
    )

    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.store = store
    app.state.sessions = sessions
    audit = app.state.audit = AuditStore(settings.data_dir / "audit.sqlite3",
                                         retention_days=settings.audit_retention_days,
                                         max_events=settings.audit_max_events)
    install_authz(app, modes=MODES, authenticator=sessions.authenticate, public_paths=(HEALTH_PATH,),
                  path_prefixes=RELAYED_PREFIXES)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(AuditMiddleware, store=audit, sessions=sessions, matrix=app.state.role_matrix)

    def set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(COOKIE_NAME, token, max_age=settings.session_ttl_seconds, path="/",
                            secure=True, httponly=True, samesite="strict")

    def clear_session_cookie(response: Response) -> None:
        response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")

    # ------------------------------------------------------------ routes propres
    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    @app.post(f"{AUTH_PREFIX}/login", status_code=204)
    def login(body: LoginRequest, request: Request) -> Response:
        client = client_key(request)
        limiter.check(body.username, client)
        user = store.get_user_by_username(body.username)
        valid = passwords.verify_password(user.password_hash if user else None, body.password)
        if not valid or user is None or user.disabled:
            limiter.record_failure(body.username, client)
            log.info("connexion refusée organisation=%s", settings.org_slug)
            raise ProblemError("UNAUTHENTICATED", INVALID_CREDENTIALS)
        limiter.record_success(body.username)
        if passwords.needs_rehash(user.password_hash):
            store.update_password_hash(user.user_id, passwords.hash_password(body.password))
        sessions.try_revoke_token(request.cookies.get(COOKIE_NAME))
        response = Response(status_code=204)
        set_session_cookie(response, sessions.open(user.user_id, user.role))
        store.purge_sessions(int(time.time()) - 86_400)
        log.info("connexion réussie organisation=%s user_id=%s role=%s", settings.org_slug, user.user_id, user.role)
        return response

    @app.post(f"{AUTH_PREFIX}/logout", status_code=204)
    def logout(principal: Annotated[Principal, Depends(current_principal)]) -> Response:
        sessions.revoke(principal)
        response = Response(status_code=204)
        clear_session_cookie(response)
        log.info("déconnexion organisation=%s user_id=%s", settings.org_slug, principal.user_id)
        return response

    @app.get(f"{AUTH_PREFIX}/session")
    def get_session(principal: Annotated[Principal, Depends(current_principal)]) -> dict[str, str]:
        return {
            "user_id": principal.user_id,
            "org_id": principal.org_id,
            "role": principal.role,
            "username": principal.username or "",
            "org_name": settings.org_name,
        }

    @app.get(f"{AUTH_PREFIX}/audit")
    def list_audit(query: Annotated[AuditQuery, Query()],
                   principal: Annotated[Principal, Depends(current_principal)]) -> dict:
        # No org_id parameter: identity and tenant come exclusively from the verified session.
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED")
        return audit.page(principal.org_id, limit=query.limit, before=query.before, action=query.action,
                          outcome=query.outcome, user_id=str(query.user_id) if query.user_id else None)

    # Collaborateurs (US-016) : enregistrées avant le relais générique /api/v1/{segment}/...
    install_collaborators(app, settings, store, limiter, client_key)

    # ------------------------------------------------------------ relais vers les services
    verify = ssl.create_default_context(cafile=str(settings.admin_ca_file)) if settings.admin_ca_file else True
    client = httpx.AsyncClient(transport=upstream_transport, timeout=httpx.Timeout(10.0, connect=2.0),
                               follow_redirects=False, verify=verify)

    @app.api_route("/api/v1/{segment}/{rest:path}", methods=RELAY_METHODS, include_in_schema=False)
    async def relay(request: Request, segment: str, rest: str) -> Response:
        operation = getattr(request.state, "operation", None)
        base = settings.upstreams.get(operation.service) if operation is not None else None
        if base is None:
            raise ProblemError("NOT_FOUND")
        headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
        headers.update(trace_headers())
        if correlation := getattr(request.state, "audit_correlation_id", None):
            headers["X-Correlation-Id"] = correlation
        if not operation.anonymous:
            principal = current_principal(request)
            headers["Authorization"] = f"Bearer {issuer.issue(principal, operation.service)}"
            if operation.operation_id in ADMIN_DELEGATION_OPERATIONS:
                headers[ADMIN_DELEGATION_HEADER] = issuer.issue(principal, "admin")
            elif operation.operation_id == "publishProvisionedEncryptionKey":
                if principal.role != "org_admin":
                    raise ProblemError("ROLE_FORBIDDEN")
                headers[ADMIN_DELEGATION_HEADER] = f"Bearer {issuer.issue(principal, 'admin')}"
        elif operation.operation_id in CLIENT_BEARER_OPERATIONS and request.headers.get("authorization"):
            headers["Authorization"] = request.headers["authorization"]
        raw_path = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1")
        try:
            upstream = await client.request(request.method, base + raw_path, params=request.query_params,
                                            content=await request.body(), headers=headers)
        except httpx.HTTPError:
            log.warning("service %s injoignable organisation=%s", operation.service, settings.org_slug)
            raise ProblemError("INTERNAL", "Service de l'organisation indisponible.") from None
        out = {k: v for k, v in upstream.headers.items() if k.lower() in FORWARD_RESPONSE_HEADERS}
        return Response(upstream.content, status_code=upstream.status_code, headers=out)

    app.router.on_shutdown.append(client.aclose)

    install_observability(app, data_dir=settings.data_dir, service="gateway", organization=settings.org_slug,
                          trust_header=False)

    return app


app = create_app()
