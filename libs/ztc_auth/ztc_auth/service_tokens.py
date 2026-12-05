"""Jetons de service : la passerelle d'une organisation les émet, ses services les vérifient.

- Signature Ed25519 (EdDSA) : la passerelle détient la clé privée, les services n'ont que
  la clé publique et ne peuvent donc pas forger de jeton.
- Claims : iss (passerelle de l'organisation), aud (service visé), sub (user_id), org_id,
  role, typ=service, iat, exp (60 s), jti.
- L'organisation et le rôle viennent de la session validée par la passerelle ; ils ne sont
  jamais lus dans la requête du client.

Jetons d'appel entre services (US-013) : un service appelant (sharing, admin) signe avec sa
propre clé Ed25519 un jeton court destiné à un autre service de la **même** organisation.
iss = ztc-service:<org>:<appelant>, aud = ztc:<service visé>, typ = service-call,
role = service:<appelant>, en-tête kid = <appelant>. Le service visé ne connaît que les clés
publiques des appelants qu'il accepte (un fichier <appelant>.pub par appelant).
"""
from __future__ import annotations

import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ztc_auth.problems import ProblemError

ALGORITHM = "EdDSA"
TOKEN_TTL = 60
MAX_TTL = 300
PUBLIC_KEY_NAME = "service-token-ed25519.pub"
UNAUTHENTICATED_DETAIL = "Jeton de service absent, expiré ou invalide."


def issuer_for(org_slug: str) -> str:
    return f"ztc-gateway:{org_slug}"


def audience_for(service: str) -> str:
    return f"ztc:{service}"


def caller_issuer_for(org_slug: str, caller: str) -> str:
    return f"ztc-service:{org_slug}:{caller}"


@dataclass(frozen=True)
class Principal:
    """Identité validée : seule source de l'utilisateur, de l'organisation et du rôle."""

    user_id: str
    org_id: str
    role: str
    username: str | None = None
    session_id: str | None = None


# ------------------------------------------------------------------ clés
def _write_new(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_or_create_signing_key(private_path: Path, public_dir: Path | None = None) -> Ed25519PrivateKey:
    """Clé privée Ed25519 de l'instance (32 octets bruts, 0600) ; publie la clé publique."""
    try:
        _write_new(private_path, Ed25519PrivateKey.generate().private_bytes_raw(), 0o600)
    except FileExistsError:
        pass
    raw = private_path.read_bytes()
    if len(raw) != 32:
        raise RuntimeError("clé de signature des jetons de service corrompue")
    key = Ed25519PrivateKey.from_private_bytes(raw)
    if public_dir is not None:
        public_dir.mkdir(parents=True, exist_ok=True)
        target = public_dir / PUBLIC_KEY_NAME
        pem = public_pem(key)
        if not target.exists() or target.read_bytes() != pem:
            tmp = public_dir / f".{PUBLIC_KEY_NAME}.{secrets.token_hex(4)}"
            tmp.write_bytes(pem)
            os.replace(tmp, target)  # remplacement atomique : un service ne lit jamais un fichier partiel
    return key


class PublicKeyFile:
    """Clé publique de la passerelle, relue si le fichier change (premier démarrage)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._cache: tuple[float, Ed25519PublicKey] | None = None

    def get(self) -> Ed25519PublicKey | None:
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            return None
        if self._cache is None or self._cache[0] != mtime:
            key = serialization.load_pem_public_key(self.path.read_bytes())
            if not isinstance(key, Ed25519PublicKey):
                raise RuntimeError("clé publique de passerelle inattendue")
            self._cache = (mtime, key)
        return self._cache[1]


# ------------------------------------------------------------------ émission (passerelle)
class ServiceTokenIssuer:
    def __init__(self, key: Ed25519PrivateKey, org_slug: str) -> None:
        self._key = key
        self.issuer = issuer_for(org_slug)

    def issue(self, principal: Principal, service: str, ttl: int = TOKEN_TTL) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": audience_for(service),
            "typ": "service",
            "sub": principal.user_id,
            "org_id": principal.org_id,
            "role": principal.role,
            "iat": now,
            "exp": now + min(ttl, MAX_TTL),
            "jti": secrets.token_urlsafe(16),
        }
        return jwt.encode(claims, self._key, algorithm=ALGORITHM)


# ------------------------------------------------------------------ vérification (services)
class ServiceTokenAuthenticator:
    """Authentifie une requête par `Authorization: Bearer <jeton de service>`."""

    def __init__(self, public_key: PublicKeyFile, *, service: str, org_slug: str, org_id: str) -> None:
        self.public_key = public_key
        self.audience = audience_for(service)
        self.issuer = issuer_for(org_slug)
        self.org_id = org_id

    def __call__(self, headers: dict[str, str], cookies: dict[str, str]) -> Principal:
        auth = headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        key = self.public_key.get()
        if key is None:
            # Clé de la passerelle pas encore publiée : impossible de vérifier, donc refus.
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        try:
            claims = jwt.decode(token.strip(), key, algorithms=[ALGORITHM], audience=self.audience, issuer=self.issuer,
                                options={"require": ["exp", "iat", "sub", "aud", "iss", "jti"]})
        except jwt.PyJWTError as exc:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL) from exc
        if claims.get("typ") != "service" or int(claims["exp"]) - int(claims["iat"]) > MAX_TTL:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        if claims.get("org_id") != self.org_id:
            raise ProblemError("ACCESS_DENIED", "Organisation différente de celle de ce service.")
        return Principal(user_id=str(claims["sub"]), org_id=self.org_id, role=claims.get("role"))


# ------------------------------------------------------------------ appels entre services (US-013)
CALLER_NAME = re.compile(r"^[a-z][a-z0-9-]{1,30}$")


class CallerTokenIssuer:
    """Côté service appelant : jeton court signé par sa propre clé, pour un service de son organisation."""

    def __init__(self, key: Ed25519PrivateKey, *, org_slug: str, caller: str) -> None:
        if not CALLER_NAME.fullmatch(caller):
            raise ValueError("nom de service appelant invalide")
        self._key = key
        self.caller = caller
        self.issuer = caller_issuer_for(org_slug, caller)

    def issue(self, target_service: str, ttl: int = TOKEN_TTL) -> str:
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": audience_for(target_service), "typ": "service-call",
                  "sub": f"service:{self.caller}", "role": f"service:{self.caller}",
                  "iat": now, "exp": now + min(ttl, MAX_TTL), "jti": secrets.token_urlsafe(16)}
        return jwt.encode(claims, self._key, algorithm=ALGORITHM, headers={"kid": self.caller})


class CallerTokenAuthenticator:
    """Côté service visé : n'accepte que les appelants dont la clé publique est installée."""

    def __init__(self, keys_dir: Path, *, service: str, org_slug: str, org_id: str,
                 allowed_callers: tuple[str, ...]) -> None:
        self.keys = {c: PublicKeyFile(Path(keys_dir) / f"{c}.pub") for c in allowed_callers if CALLER_NAME.fullmatch(c)}
        self.audience = audience_for(service)
        self.org_slug = org_slug
        self.org_id = org_id

    def __call__(self, headers: dict[str, str], cookies: dict[str, str]) -> Principal:
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        try:
            caller = jwt.get_unverified_header(token.strip()).get("kid")
        except jwt.PyJWTError:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL) from None
        key = self.keys[caller].get() if caller in self.keys else None
        if key is None:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        try:
            claims = jwt.decode(token.strip(), key, algorithms=[ALGORITHM], audience=self.audience,
                                issuer=caller_issuer_for(self.org_slug, caller),
                                options={"require": ["exp", "iat", "sub", "aud", "iss", "jti"]})
        except jwt.PyJWTError:
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL) from None
        if (claims.get("typ") != "service-call" or claims.get("role") != f"service:{caller}"
                or int(claims["exp"]) - int(claims["iat"]) > MAX_TTL):
            raise ProblemError("UNAUTHENTICATED", UNAUTHENTICATED_DETAIL)
        return Principal(user_id=f"service:{caller}", org_id=self.org_id, role=f"service:{caller}")
