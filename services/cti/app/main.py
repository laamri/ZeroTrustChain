"""Service CTI : contrôle d'accès commun et diagnostic de la liaison MISP."""
from __future__ import annotations

from fastapi import Depends, FastAPI
from pydantic import BaseModel, Field
from ztc_auth import ProblemError, current_principal, install_service_authz, require_same_org
from ztc_auth.service_tokens import Principal

from app.config import SERVICE_NAME, load_settings
from app.misp import MispAuthenticationError, MispInvalidResponse, MispUnavailable, PyMispAdapter
from app.misp_config import MispConfigError, MispConfigScopeError, MispConfigStore

HEALTH_PATH = "/internal/cti/health"
MISP_CONFIG_PATH = "/api/v1/cti/misp/config"
MISP_DIAGNOSTIC_PATH = "/api/v1/cti/misp/diagnostic"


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

    @app.post(MISP_DIAGNOSTIC_PATH)
    def diagnose_misp(principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            current = config_store.load()
            if current is None:
                raise ProblemError("CONFLICT", "Configuration MISP non définie.")
            api_key = config_store.read_api_key(current.secret_ref)
        except MispConfigScopeError:
            raise ProblemError("ACCESS_DENIED", "Configuration MISP hors du périmètre de cette organisation.") from None
        except MispConfigError:
            raise ProblemError("VALIDATION_FAILED", "Configuration ou secret MISP indisponible.") from None
        try:
            result = adapter.diagnose(url=current.url, api_key=api_key)
        except MispUnavailable:
            raise ProblemError("MISP_UNREACHABLE", "L'instance MISP est indisponible.") from None
        except MispAuthenticationError:
            raise ProblemError("MISP_AUTHENTICATION_FAILED", "MISP a refusé la clé API configurée.") from None
        except MispInvalidResponse:
            raise ProblemError("MISP_INVALID_RESPONSE", "MISP a retourné une réponse inattendue.") from None
        return {"status": result.status, "url": current.url, "version": result.version}

    return app


app = create_app()
