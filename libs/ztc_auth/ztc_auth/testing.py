"""Aides de test : passerelle factice qui émet des jetons de service pour une organisation.

Les clés sont générées à chaque test, dans un répertoire temporaire. Jamais chargé en
production.
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ztc_auth.service_tokens import (
    ALGORITHM,
    CallerTokenIssuer,
    Principal,
    caller_issuer_for,
    public_pem,
    ServiceTokenIssuer,
    audience_for,
    issuer_for,
    load_or_create_signing_key,
)


class FakeGateway:
    def __init__(self, directory: Path, org_slug: str, org_id: str) -> None:
        self.org_slug, self.org_id = org_slug, org_id
        self.key = load_or_create_signing_key(directory / "private.key", directory / "pub")
        self.public_key_file = directory / "pub" / "service-token-ed25519.pub"
        self.issuer = ServiceTokenIssuer(self.key, org_slug)

    def token(self, role: str, service: str, *, user_id: str | None = None, org_id: str | None = None) -> str:
        principal = Principal(user_id=user_id or str(uuid.uuid4()), org_id=org_id or self.org_id, role=role)
        return self.issuer.issue(principal, service)

    def headers(self, role: str, service: str, **kw) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(role, service, **kw)}"}

    def raw_token(self, service: str, *, key: Ed25519PrivateKey | None = None, **overrides) -> str:
        now = int(time.time())
        claims = {"iss": issuer_for(self.org_slug), "aud": audience_for(service), "typ": "service",
                  "sub": str(uuid.uuid4()), "org_id": self.org_id, "role": "reader", "iat": now, "exp": now + 60,
                  "jti": uuid.uuid4().hex}
        claims.update(overrides)
        return jwt.encode(claims, key or self.key, algorithm=ALGORITHM)


class FakeCaller:
    """Service appelant factice (sharing, admin…) : clé Ed25519 jetable, clé publique déposée
    dans le répertoire des appelants du service visé (US-013)."""

    def __init__(self, keys_dir: Path, org_slug: str, caller: str) -> None:
        self.caller, self.org_slug = caller, org_slug
        self.key = Ed25519PrivateKey.generate()
        keys_dir.mkdir(parents=True, exist_ok=True)
        (keys_dir / f"{caller}.pub").write_bytes(public_pem(self.key))
        self.issuer = CallerTokenIssuer(self.key, org_slug=org_slug, caller=caller)

    def headers(self, service: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.issuer.issue(service)}"}

    def raw_token(self, service: str, *, key: Ed25519PrivateKey | None = None, kid: str | None = None,
                  **overrides) -> str:
        now = int(time.time())
        claims = {"iss": caller_issuer_for(self.org_slug, self.caller), "aud": audience_for(service),
                  "typ": "service-call", "sub": f"service:{self.caller}", "role": f"service:{self.caller}",
                  "iat": now, "exp": now + 60, "jti": uuid.uuid4().hex}
        claims.update(overrides)
        return jwt.encode(claims, key or self.key, algorithm=ALGORITHM, headers={"kid": kid or self.caller})


def concrete_path(template: str) -> str:
    """Remplace les paramètres d'un chemin du contrat par des valeurs plausibles."""
    import re

    samples = {"publication_id": "0x" + "ab" * 32, "org_id": "0x" + "cd" * 32, "version": "1"}
    return re.sub(r"\{([^/{}]+)\}", lambda m: samples.get(m.group(1), str(uuid.uuid4())), template)


def matrix_cases(matrix, service: str) -> list[tuple[str, str, str, str]]:
    """(operation_id, méthode, chemin concret, rôle) pour chaque opération du service et chaque rôle."""
    return [(op.operation_id, op.method, concrete_path(op.path), role)
            for op in matrix.operations if op.service == service for role in matrix.roles]
