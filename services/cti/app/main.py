"""Service CTI : contrôle d'accès commun et diagnostic de la liaison MISP."""
from __future__ import annotations

from fastapi import Depends, FastAPI, Query, Response
from pydantic import BaseModel, Field
from ztc_auth import ProblemError, current_principal, install_service_authz, require_same_org
from ztc_auth.service_tokens import Principal

from app.config import SERVICE_NAME, load_settings
from app.events import (
    DEFAULT_LIMIT, MAX_PAGE, UUID_PATTERN, EventQueryError, EventShapeError, detail, encode_cursor, page_request,
    parse_filters, summarize,
)
from app.misp import MispAuthenticationError, MispInvalidResponse, MispUnavailable, PyMispAdapter
from app.misp_config import MispConfigError, MispConfigScopeError, MispConfigStore

HEALTH_PATH = "/internal/cti/health"
MISP_CONFIG_PATH = "/api/v1/cti/misp/config"
MISP_DIAGNOSTIC_PATH = "/api/v1/cti/misp/diagnostic"
EVENTS_PATH = "/api/v1/cti/events"
EVENT_PATH = "/api/v1/cti/events/{event_uuid}"


class MispConfigUpdate(BaseModel):
    url: str = Field(min_length=8, max_length=512)
    secret_ref: str = Field(min_length=1, max_length=64)

    class Config:
        extra = "forbid"


def _assert_org(principal: Principal, org_id: str) -> None:
    require_same_org(principal, org_id)


def create_app() -> FastAPI:
    settings = load_settings()
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,))
    config_store = MispConfigStore(
        org_slug=settings.org_slug,
        org_id=settings.org_id,
        data_dir=settings.data_dir,
        secrets_dir=settings.misp_secrets_dir,
    )
    app.state.settings = settings
    app.state.misp_config_store = config_store
    adapter = PyMispAdapter(
        timeout_seconds=settings.misp_timeout_seconds,
        tls_verify=str(settings.misp_ca_bundle_file) if settings.misp_ca_bundle_file else settings.misp_tls_verify,
    )

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    @app.get(MISP_CONFIG_PATH)
    def get_misp_config(principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            current = config_store.load()
        except MispConfigScopeError:
            raise ProblemError("ACCESS_DENIED", "Configuration MISP hors du périmètre de cette organisation.") from None
        except MispConfigError:
            raise ProblemError("CONFLICT", "Configuration MISP illisible ou invalide.") from None
        if current is None:
            return {"configured": False, "url": None, "secret_ref": None}
        return {"configured": True, "url": current.url, "secret_ref": current.secret_ref}

    @app.put(MISP_CONFIG_PATH)
    def update_misp_config(
        payload: MispConfigUpdate,
        principal: Principal = Depends(current_principal),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            updated = config_store.save(payload.url, payload.secret_ref)
        except MispConfigError as exc:
            raise ProblemError("VALIDATION_FAILED", str(exc)) from None
        return {"configured": True, "url": updated.url, "secret_ref": updated.secret_ref}

    def misp_connection() -> tuple[str, str]:
        """URL et clé du seul MISP de cette instance : jamais choisis à partir de la requête."""
        try:
            current = config_store.load()
            if current is None:
                raise ProblemError("CONFLICT", "Configuration MISP non définie.")
            return current.url, config_store.read_api_key(current.secret_ref)
        except MispConfigScopeError:
            raise ProblemError("ACCESS_DENIED", "Configuration MISP hors du périmètre de cette organisation.") from None
        except MispConfigError:
            raise ProblemError("VALIDATION_FAILED", "Configuration ou secret MISP indisponible.") from None

    def call_misp(operation):
        try:
            return operation()
        except MispUnavailable:
            raise ProblemError("MISP_UNREACHABLE", "L'instance MISP est indisponible.") from None
        except MispAuthenticationError:
            raise ProblemError("MISP_AUTHENTICATION_FAILED", "MISP a refusé la clé API configurée.") from None
        except (MispInvalidResponse, EventShapeError):
            raise ProblemError("MISP_INVALID_RESPONSE", "MISP a retourné une réponse inattendue.") from None

    @app.post(MISP_DIAGNOSTIC_PATH)
    def diagnose_misp(principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        url, api_key = misp_connection()
        result = call_misp(lambda: adapter.diagnose(url=url, api_key=api_key))
        return {"status": result.status, "url": url, "version": result.version}

    @app.get(EVENTS_PATH)
    def list_events(
        response: Response,
        principal: Principal = Depends(current_principal),
        cursor: str | None = Query(default=None, max_length=256),
        limit: int = Query(default=DEFAULT_LIMIT),
        q: str | None = Query(default=None),
        date_from: str | None = Query(default=None),
        date_to: str | None = Query(default=None),
        ioc_type: str | None = Query(default=None),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            filters = parse_filters(q, date_from, date_to, ioc_type)
            request = page_request(filters, limit, cursor)
        except EventQueryError as exc:
            raise ProblemError("VALIDATION_FAILED", str(exc)) from None
        url, api_key = misp_connection()

        def fetch() -> dict:
            raw = adapter.search_events(url=url, api_key=api_key, request=request)
            items = [summarize(item) for item in raw[: request.limit]]
            more = len(raw) >= request.limit and request.page < MAX_PAGE
            return {
                "items": items,
                "next_cursor": encode_cursor(filters, request.page + 1, request.limit) if more else None,
            }

        response.headers["Cache-Control"] = "no-store"
        return call_misp(fetch)

    @app.get(EVENT_PATH)
    def get_event(event_uuid: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        if not UUID_PATTERN.fullmatch(event_uuid):
            raise ProblemError("VALIDATION_FAILED", "Identifiant d'événement invalide.")
        url, api_key = misp_connection()
        raw = call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid.lower()))
        if raw is None:
            raise ProblemError("NOT_FOUND", "Événement introuvable dans le MISP de cette organisation.")
        response.headers["Cache-Control"] = "no-store"
        return call_misp(lambda: detail(raw))

    return app


app = create_app()
