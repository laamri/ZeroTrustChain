"""Sessions utilisateur : jeton signé borné + état serveur révocable.

Le cookie contient un JWT HS256 signé avec la clé de l'instance. Il porte l'utilisateur,
l'organisation, le rôle, un identifiant de session aléatoire et une expiration. Sur chaque
route protégée, la passerelle contrôle :

1. la signature, l'algorithme, l'émetteur, l'audience et l'expiration du jeton ;
2. que l'organisation du jeton est celle de l'instance ;
3. que la session existe côté serveur, n'est ni révoquée ni expirée (déconnexion) ;
4. que le compte existe, est actif et a toujours le rôle inscrit dans le jeton.
"""
from __future__ import annotations

import secrets
import time

import jwt
from ztc_auth import Principal, ProblemError

from app.config import Settings
from app.store import ROLES, Store

COOKIE_NAME = "__Host-cti_session"
SESSION_AUDIENCE = "ztc-session"
ALGORITHM = "HS256"
UNAUTHENTICATED_DETAIL = "Session absente, expirée ou invalide."


class SessionManager:
    def __init__(self, settings: Settings, store: Store, key: bytes) -> None:
        self.settings = settings
        self.store = store
        self._key = key
        self.issuer = f"ztc-gateway:{settings.org_slug}"

    def open(self, user_id: str, role: str) -> str:
        now = int(time.time())
        exp = now + self.settings.session_ttl_seconds
        sid = secrets.token_urlsafe(32)
        self.store.create_session(sid, user_id, now, exp)
        claims = {
            "iss": self.issuer,
            "aud": SESSION_AUDIENCE,
            "typ": "session",
            "sub": user_id,
            "org_id": self.settings.org_id,
            "role": role,
            "sid": sid,
            "iat": now,
            "exp": exp,
        }
        return jwt.encode(claims, self._key, algorithm=ALGORITHM)

    def _decode(self, token: str) -> dict:
        try:
            return jwt.decode(
                token,
                self._key,
                algorithms=[ALGORITHM],
                audience=SESSION_AUDIENCE,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "sub", "sid", "aud", "iss"]},
            )
        except jwt.PyJWTError as exc:
            # Signature, expiration, algorithme ou format : même refus, sans détail.
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL) from exc

    def validate(self, token: str | None) -> Principal:
        if not token:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        claims = self._decode(token)
        if claims.get("typ") != "session" or claims.get("org_id") != self.settings.org_id:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        now = int(time.time())
        row = self.store.get_session(str(claims["sid"]))
        if row is None or row.revoked_at is not None or row.expires_at <= now or row.user_id != claims["sub"]:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        user = self.store.get_user(claims["sub"])
        if user is None or user.disabled or user.role != claims.get("role") or user.role not in ROLES:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        return Principal(user_id=user.user_id, org_id=self.settings.org_id, role=user.role, username=user.username,
                         session_id=str(claims["sid"]))

    def authenticate(self, headers: dict[str, str], cookies: dict[str, str]) -> Principal:
        """Authentificateur du middleware partagé : seule la session (cookie) fait foi."""
        return self.validate(cookies.get(COOKIE_NAME))

    def revoke(self, principal: Principal) -> None:
        if principal.session_id:
            self.store.revoke_session(principal.session_id, int(time.time()))

    def try_revoke_token(self, token: str | None) -> None:
        """Ferme une session encore valide (nouvelle connexion depuis le même navigateur)."""
        if not token:
            return
        try:
            self.revoke(self.validate(token))
        except ProblemError:
            pass
