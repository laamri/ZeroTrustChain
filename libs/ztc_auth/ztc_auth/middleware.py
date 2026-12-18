"""Middleware commun d'authentification et d'autorisation (US-009).

Une seule implémentation, importée par la passerelle et par chaque service. Pour chaque
requête HTTP :

1. la route doit figurer dans la matrice des rôles pour ce service, sinon 404 (refus par
   défaut : une route ajoutée sans être déclarée dans le contrat n'est jamais servie) ;
2. route `anonymous` : servie sans identité ;
3. route réservée aux appels de service (`service:*`, `org:*`) : refusée sauf si le service
   a configuré un authentificateur d'appelants (US-013) ; le rôle `service:<appelant>` doit
   alors figurer dans les `x-roles` de l'opération ;
4. sinon, l'authentificateur valide la session ou le jeton de service et produit le
   `Principal` : utilisateur, organisation et rôle ne viennent que de là ;
5. un rôle hors de la matrice est refusé (403) ;
6. en mode `authorize`, le rôle doit figurer dans les `x-roles` de l'opération (403).

Le mode `authenticate` sert à la passerelle pour les routes qu'elle relaie : elle établit
l'identité, le service destinataire applique lui-même les rôles.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable

from starlette.datastructures import Headers
from starlette.requests import cookie_parser
from starlette.types import ASGIApp, Receive, Scope, Send

from ztc_auth.matrix import Operation, RoleMatrix
from ztc_auth.problems import ProblemError, problem_response
from ztc_auth.service_tokens import Principal

Authenticator = Callable[[dict[str, str], dict[str, str]], Principal]
MODES = ("authorize", "authenticate")


class AuthzMiddleware:
    def __init__(self, app: ASGIApp, *, matrix: RoleMatrix, modes: dict[str, str], authenticator: Authenticator,
                 public_paths: Iterable[str] = (), path_prefixes: dict[str, tuple[str, ...]] | None = None,
                 service_authenticator: Authenticator | None = None,
                 delegated_prefixes: Iterable[str] = ()) -> None:
        if not modes or any(m not in MODES for m in modes.values()):
            raise ValueError(f"modes invalides : {modes}")
        self.app = app
        self.matrix = matrix
        self.modes = dict(modes)
        self.services = frozenset(modes)
        self.authenticator = authenticator
        self.service_authenticator = service_authenticator
        self.public_paths = frozenset(public_paths)
        # Restreint, par service, les chemins pris en compte (ex. la passerelle ne relaie que /api/).
        self.path_prefixes = path_prefixes or {}
        # Préfixes authentifiés par un autre middleware obligatoire (ex. /exchange/v1 : requêtes
        # signées entre organisations, US-028/US-029). Jamais vide par défaut.
        self.delegated_prefixes = tuple(p.rstrip("/") for p in delegated_prefixes)
        if any(not p.startswith("/") or len(p) < 2 for p in self.delegated_prefixes):
            raise ValueError("préfixe délégué invalide")

    def _match(self, method: str, path: str) -> Operation | None:
        op = self.matrix.match(method, path, self.services)
        if op is not None and op.service in self.path_prefixes and not path.startswith(self.path_prefixes[op.service]):
            return None
        return op

    def decide(self, method: str, path: str, headers: dict[str, str], cookies: dict[str, str]):
        op = self._match(method, path)
        if op is None:
            raise ProblemError("NOT_FOUND")
        if op.anonymous:
            return op, None
        if not op.human_roles:
            if self.service_authenticator is None:
                raise ProblemError("UNAUTHENTICATED", "Route réservée aux appels de service authentifiés.")
            principal = self.service_authenticator(headers, cookies)
            if not op.allows(principal.role):
                raise ProblemError("ROLE_FORBIDDEN", "Ce service appelant n'est pas autorisé pour cette action.")
            return op, principal
        try:
            principal = self.authenticator(headers, cookies)
        except ProblemError as exc:
            # Mixed read routes explicitly permit both gateway users and installed callers.
            # The caller must still authenticate fully before its role is checked.
            if (exc.code != "UNAUTHENTICATED" or self.service_authenticator is None
                    or not any(role.startswith("service:") for role in op.roles)):
                raise
            principal = self.service_authenticator(headers, cookies)
            if not op.allows(principal.role):
                raise ProblemError("ROLE_FORBIDDEN", "Ce service appelant n'est pas autorisé pour cette action.")
            return op, principal
        if not self.matrix.is_known_role(principal.role):
            raise ProblemError("ROLE_FORBIDDEN", "Rôle inconnu : refusé par défaut.")
        if self.modes[op.service] == "authorize" and not op.allows(principal.role):
            raise ProblemError("ROLE_FORBIDDEN", "Votre rôle ne permet pas cette action.")
        return op, principal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method, path = scope["method"], scope["path"]
        if path in self.public_paths and method in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return
        if any(path == p or path.startswith(p + "/") for p in self.delegated_prefixes):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        cookies = cookie_parser(headers.get("cookie", ""))
        try:
            op, principal = self.decide(method, path, {k.lower(): v for k, v in headers.items()}, cookies)
        except ProblemError as exc:
            response = problem_response(exc.code, exc.detail, instance=path, headers=exc.headers)
            await response(scope, receive, send)
            return
        state = scope.setdefault("state", {})
        state["principal"] = principal
        state["operation"] = op
        await self.app(scope, receive, send)
