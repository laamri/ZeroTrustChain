"""Bibliothèque partagée d'authentification et d'autorisation ZeroTrustChain (US-009).

Une seule implémentation pour la passerelle et tous les services : aucune copie divergente.
"""
from ztc_auth.fastapi_support import (
    AuthConfigError,
    current_principal,
    install_authz,
    install_error_handlers,
    install_service_authz,
    require_same_org,
)
from ztc_auth.matrix import Operation, RoleMatrix
from ztc_auth.middleware import AuthzMiddleware
from ztc_auth.problems import ProblemError, new_correlation_id, problem_response
from ztc_auth.service_tokens import (
    CallerTokenAuthenticator,
    CallerTokenIssuer,
    Principal,
    PublicKeyFile,
    ServiceTokenAuthenticator,
    ServiceTokenIssuer,
    load_or_create_signing_key,
)

__all__ = [
    "AuthConfigError", "AuthzMiddleware", "CallerTokenAuthenticator", "CallerTokenIssuer", "Operation", "Principal", "ProblemError", "PublicKeyFile", "RoleMatrix",
    "ServiceTokenAuthenticator", "ServiceTokenIssuer", "current_principal", "install_authz", "install_error_handlers",
    "install_service_authz", "load_or_create_signing_key", "new_correlation_id", "problem_response", "require_same_org",
]
