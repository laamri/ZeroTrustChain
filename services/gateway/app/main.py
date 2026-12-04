"""Passerelle d'une organisation : connexion, session et déconnexion (US-008).

Routes (Docs/contracts/v1/openapi/gateway.openapi.yaml) :
- POST /api/v1/auth/login    anonyme : ouvre une session (cookie __Host-cti_session)
- POST /api/v1/auth/logout   session : révoque la session côté serveur
- GET  /api/v1/auth/session  session : utilisateur, organisation et rôle courants
- GET  /internal/gateway/health

Une instance par organisation : ses utilisateurs, ses sessions et ses clés lui sont propres.
"""

import logging
import time
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import passwords
from app.config import SERVICE_NAME, Settings, load_settings
from app.keys import load_or_create_session_key
from app.problems import ProblemError, new_correlation_id, problem_response
from app.ratelimit import LoginRateLimiter
from app.sessions import COOKIE_NAME, Principal, SessionManager
from app.store import Store

HEALTH_PATH = "/internal/gateway/health"
AUTH_PREFIX = "/api/v1/auth"
INVALID_CREDENTIALS = "Identifiants invalides ou compte inactif."

log = logging.getLogger("ztc.gateway")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=passwords.PASSWORD_MIN, max_length=passwords.PASSWORD_MAX)


def client_key(request: Request) -> str:
    # X-Real-IP est posé par la passerelle Nginx (le service n'est joignable que par le réseau interne).
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "inconnu")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    store = Store(settings.data_dir / "gateway.sqlite3")
    sessions = SessionManager(settings, store, load_or_create_session_key(settings.data_dir))
    limiter = LoginRateLimiter(settings, store)

    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.store = store
    app.state.sessions = sessions

    # ------------------------------------------------------------ erreurs
    @app.exception_handler(ProblemError)
    async def on_problem(request: Request, exc: ProblemError):
        return problem_response(exc.code, exc.detail, instance=request.url.path, headers=exc.headers, errors=exc.errors)

    @app.exception_handler(RequestValidationError)
    async def on_validation(request: Request, exc: RequestValidationError):
        # Jamais la valeur saisie (`input`) : elle peut contenir un mot de passe.
        errors = [
            {"pointer": "/" + "/".join(str(p) for p in e.get("loc", ())[1:]), "message": str(e.get("msg", ""))[:200]}
            for e in exc.errors()
        ]
        return problem_response("VALIDATION_FAILED", "Corps de requête non conforme au contrat.",
                                instance=request.url.path, errors=errors)

    @app.exception_handler(StarletteHTTPException)
    async def on_http(request: Request, exc: StarletteHTTPException):
        return problem_response("NOT_FOUND", instance=request.url.path)

    @app.exception_handler(Exception)
    async def on_error(request: Request, exc: Exception):
        correlation_id = new_correlation_id()
        log.error("erreur interne correlation_id=%s type=%s", correlation_id, type(exc).__name__)
        return problem_response("INTERNAL", correlation_id=correlation_id)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if request.url.path.startswith(AUTH_PREFIX):
            response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------ dépendances
    def current_principal(request: Request) -> Principal:
        return sessions.validate(request.cookies.get(COOKIE_NAME))

    def set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(COOKIE_NAME, token, max_age=settings.session_ttl_seconds, path="/",
                            secure=True, httponly=True, samesite="strict")

    def clear_session_cookie(response: Response) -> None:
        response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")

    # ------------------------------------------------------------ routes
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
            "username": principal.username,
            "org_name": settings.org_name,
        }

    return app


app = create_app()
