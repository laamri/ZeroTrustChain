"""Intégration FastAPI : gestion des erreurs, installation du middleware, dépendances."""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from ztc_auth.matrix import RoleMatrix
from ztc_auth.middleware import Authenticator, AuthzMiddleware
from ztc_auth.problems import ProblemError, new_correlation_id, problem_response
from ztc_auth.service_tokens import CallerTokenAuthenticator, Principal, PublicKeyFile, ServiceTokenAuthenticator

ORG_ID_PATTERN = re.compile(r"^0x[0-9a-f]{64}$")
DEFAULT_PUBLIC_KEY = "/run/ztc/gateway-pub/service-token-ed25519.pub"
DEFAULT_CALLER_KEYS = "/run/ztc/callers"
log = logging.getLogger("ztc.auth")


class AuthConfigError(RuntimeError):
    """Configuration d'authentification absente ou invalide : le service refuse de démarrer."""


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ProblemError)
    async def on_problem(request: Request, exc: ProblemError):
        return problem_response(exc.code, exc.detail, instance=request.url.path, headers=exc.headers, errors=exc.errors)

    @app.exception_handler(RequestValidationError)
    async def on_validation(request: Request, exc: RequestValidationError):
        # Jamais la valeur saisie (`input`) : elle peut contenir un mot de passe ou un secret.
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
        return problem_response("INTERNAL", correlation_id=correlation_id,
                                headers={"X-Trace-Id": request.scope.get("state", {}).get("trace_id", correlation_id)})


def install_authz(app: FastAPI, *, modes: dict[str, str], authenticator: Authenticator,
                  public_paths: tuple[str, ...] = (), matrix: RoleMatrix | None = None,
                  path_prefixes: dict[str, tuple[str, ...]] | None = None,
                  service_authenticator: Authenticator | None = None,
                  delegated_prefixes: tuple[str, ...] = ()) -> RoleMatrix:
    matrix = matrix or RoleMatrix.load()
    install_error_handlers(app)
    app.add_middleware(AuthzMiddleware, matrix=matrix, modes=modes, authenticator=authenticator,
                       public_paths=public_paths, path_prefixes=path_prefixes,
                       service_authenticator=service_authenticator, delegated_prefixes=delegated_prefixes)
    app.state.role_matrix = matrix
    return matrix


def install_service_authz(app: FastAPI, *, service: str, org_slug: str, public_paths: tuple[str, ...],
                          matrix: RoleMatrix | None = None, allowed_callers: tuple[str, ...] = (),
                          delegated_prefixes: tuple[str, ...] = ()) -> RoleMatrix:
    """Protection standard d'un service métier : jeton de service émis par la passerelle de
    son organisation, rôles appliqués par le service lui-même.

    `allowed_callers` (US-013) : services de la même organisation autorisés à appeler les
    routes `service:*`, avec leurs clés publiques dans CALLER_PUBLIC_KEY_DIR. Sans cela, ces
    routes restent refusées par défaut.

    `delegated_prefixes` : préfixes que ce middleware laisse passer parce qu'un autre middleware,
    installé par l'appelant, les authentifie (ex. `install_exchange_auth` sur /exchange/v1)."""
    org_id = os.environ.get("ORG_ID", "").strip()
    if not ORG_ID_PATTERN.fullmatch(org_id):
        raise AuthConfigError("ORG_ID manquant ou invalide (attendu : 0x + 64 hexadécimaux minuscules)")
    key_file = PublicKeyFile(Path(os.environ.get("GATEWAY_PUBLIC_KEY_FILE", DEFAULT_PUBLIC_KEY)))
    authenticator = ServiceTokenAuthenticator(key_file, service=service, org_slug=org_slug, org_id=org_id)
    callers = None
    if allowed_callers:
        callers = CallerTokenAuthenticator(Path(os.environ.get("CALLER_PUBLIC_KEY_DIR", DEFAULT_CALLER_KEYS)),
                                           service=service, org_slug=org_slug, org_id=org_id,
                                           allowed_callers=allowed_callers)
    return install_authz(app, modes={service: "authorize"}, authenticator=authenticator,
                         public_paths=public_paths, matrix=matrix, service_authenticator=callers,
                         delegated_prefixes=delegated_prefixes)


def current_principal(request: Request) -> Principal:
    """Dépendance FastAPI : identité posée par le middleware (jamais lue dans la requête)."""
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise ProblemError("UNAUTHENTICATED")
    return principal


def require_same_org(principal: Principal, org_id: str) -> None:
    """Refuse toute action sur une autre organisation, même si le client change l'identifiant."""
    if org_id != principal.org_id:
        raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")
