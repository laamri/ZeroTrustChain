"""Clés de chiffrement des destinataires (US-021, ADR-001 D6/D8/D9) : seules des clés vérifiées sont retenues.

Une clé est vérifiée si l'entrée d'annuaire du destinataire :
- vient de l'annuaire du coordinateur, lu en HTTPS avec une requête signée Ed25519 (chaîne ADR-001) ;
- désigne une organisation `active` portant exactement l'`org_id` demandé ;
- contient une clé RSA-OAEP-256 de 3072 bits, en vigueur (not_before passé, non révoquée), dont
  l'empreinte annoncée est bien `0x` + SHA-256 du DER/SPKI de la clé publiée.

Sans annuaire configuré ou joignable, aucun destinataire n'est accepté (échec fermé). Le recoupement du
statut on-chain (D9) est refait avant chiffrement par la publication (US-023/US-026).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

ORG_ID = re.compile(r"^0x[0-9a-f]{64}$")
KID = re.compile(r"^[a-z0-9-]{3,64}$")
DOMAIN = "CTI-SHARE/v1"


class RecipientRejected(Exception):
    """Destinataire refusé : message assaini, sans détail de clé."""


class DirectoryUnavailable(Exception):
    """Annuaire non configuré ou injoignable : la vérification est impossible, donc refusée."""


@dataclass(frozen=True)
class VerifiedKey:
    org_id: str
    display_name: str
    kid: str
    fingerprint_sha256: str
    # Clé publique dont l'empreinte a été recoupée (US-023 : enveloppement) ; absente des comparaisons.
    public_key: RSAPublicKey | None = field(default=None, repr=False, compare=False)


class RecipientDirectory(Protocol):
    def verify(self, org_id: str) -> VerifiedKey: ...


def _when(value: object) -> datetime | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z", value):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def fingerprint(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "0x" + hashlib.sha256(der).hexdigest()


def verify_entry(entry: object, org_id: str, now: datetime) -> VerifiedKey:
    """Contrôle une entrée `organization.schema.json` ; lève RecipientRejected si rien n'est sûr."""
    if not isinstance(entry, dict) or entry.get("org_id") != org_id:
        raise RecipientRejected("entrée d'annuaire incohérente")
    if entry.get("status") != "active":
        raise RecipientRejected("organisation non active dans l'annuaire")
    candidates = []
    for key in entry.get("encryption_keys") or []:
        if not isinstance(key, dict) or key.get("alg") != "RSA-OAEP-256" or not KID.fullmatch(str(key.get("kid", ""))):
            continue
        not_before, revoked = _when(key.get("not_before")), key.get("revoked_at")
        if not_before is None or not_before > now:
            continue
        if revoked is not None and ((_when(revoked) or now) <= now):
            continue
        try:
            public = serialization.load_pem_public_key(str(key.get("public_key_pem", "")).encode("ascii"))
        except (ValueError, TypeError, UnicodeError):
            continue
        if not isinstance(public, RSAPublicKey) or public.key_size != 3072:
            continue
        if fingerprint(public) != key.get("fingerprint_sha256"):
            continue
        candidates.append((not_before, key["kid"], key["fingerprint_sha256"], public))
    if not candidates:
        raise RecipientRejected("aucune clé de chiffrement vérifiée")
    _, kid, digest, public = max(candidates, key=lambda c: (c[0], c[1]))  # la plus récente en vigueur
    name = entry.get("display_name") if isinstance(entry.get("display_name"), str) else org_id[:10]
    return VerifiedKey(org_id=org_id, display_name=name, kid=kid, fingerprint_sha256=digest, public_key=public)


def signing_string(*, chain_id: int, org_id: str, kid: str, recipient_org_id: str, method: str, target: str,
                   body: bytes, date: str, nonce: str) -> bytes:
    """Chaîne canonique ADR-001 D8 (identique à tools/contracts/ctishare_crypto.py)."""
    lines = [DOMAIN, str(chain_id), org_id, kid, recipient_org_id, method.upper(), target,
             hashlib.sha256(body).hexdigest(), date, nonce]
    if any("\n" in line for line in lines):
        raise ValueError("saut de ligne interdit dans un champ signé")
    return "\n".join(lines).encode("utf-8")


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class DirectoryConfig:
    url: str
    coordinator_org_id: str
    chain_id: int
    org_id: str
    signing_kid: str
    signing_key_file: Path
    ca_file: Path | None
    # Clé publique de chiffrement provisionnée (US-005) et son kid : publication par l'admin (US-020).
    encryption_kid: str | None = None
    encryption_public_key_file: Path | None = None


class DirectoryRefused(Exception):
    """Refus explicite de l'annuaire du coordinateur : code d'erreur du contrat v1, sans détail sensible."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status, self.code = status, code


@dataclass(frozen=True)
class OwnKey:
    kid: str
    public_key_pem: str
    fingerprint_sha256: str


def load_own_key(kid: str | None, path: Path | None) -> OwnKey:
    """Clé publique RSA 3072 locale ; la clé privée n'est jamais lue ici."""
    if not kid or not KID.fullmatch(kid) or path is None:
        raise DirectoryUnavailable("clé de chiffrement de l'organisation non configurée")
    try:
        public = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError):
        raise DirectoryUnavailable("clé publique de chiffrement illisible") from None
    if not isinstance(public, RSAPublicKey) or public.key_size != 3072:
        raise DirectoryUnavailable("clé publique de chiffrement non conforme (RSA 3072 attendu)")
    pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return OwnKey(kid=kid, public_key_pem=pem, fingerprint_sha256=fingerprint(public))


class UnconfiguredDirectory:
    def verify(self, org_id: str) -> VerifiedKey:
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")

    def entry(self, org_id: str) -> dict:
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")

    def request_signer(self):
        raise DirectoryUnavailable("clé de signature des requêtes non configurée")

    def listing(self):
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")

    def own_key(self) -> OwnKey:
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")

    def own_entry(self):
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")

    def declare(self, operation_id: str, delegation: str):
        raise DirectoryUnavailable("annuaire des clés non configuré pour cette organisation")


class HttpDirectory:
    def __init__(self, config: DirectoryConfig, *, clock=lambda: datetime.now(timezone.utc), transport=None):
        if not config.url.startswith("https://"):
            raise ValueError("DIRECTORY_URL doit être en HTTPS")
        raw = config.signing_key_file.read_bytes()
        if len(raw) != 32:
            raise ValueError("clé de signature des requêtes invalide (32 octets Ed25519 attendus)")
        self.config, self.clock = config, clock
        self.key = Ed25519PrivateKey.from_private_bytes(raw)
        verify: ssl.SSLContext | bool = ssl.create_default_context(cafile=str(config.ca_file)) if config.ca_file else True
        self.client = httpx.Client(timeout=httpx.Timeout(5.0, connect=2.0), verify=verify, transport=transport,
                                   follow_redirects=False)

    def headers(self, method: str, target: str, body: bytes = b"") -> dict[str, str]:
        date = self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        nonce = _b64u(os.urandom(16))
        signature = self.key.sign(signing_string(
            chain_id=self.config.chain_id, org_id=self.config.org_id, kid=self.config.signing_kid,
            recipient_org_id=self.config.coordinator_org_id, method=method, target=target, body=body,
            date=date, nonce=nonce))
        return {"Accept": "application/json", "CTI-Share-Org": self.config.org_id,
                "CTI-Share-Kid": self.config.signing_kid, "CTI-Share-Date": date, "CTI-Share-Nonce": nonce,
                "CTI-Share-Content-SHA256": hashlib.sha256(body).hexdigest(), "CTI-Share-Signature": _b64u(signature)}

    def verify(self, org_id: str) -> VerifiedKey:
        return verify_entry(self.entry(org_id), org_id, self.clock())

    def request_signer(self):
        """US-031 : clé de signature des requêtes d'échange de cette organisation."""
        from app.receptions import RequestSigner
        return RequestSigner(self.config.org_id, self.config.signing_kid, self.key, self.config.chain_id)

    def entry(self, org_id: str) -> dict:
        """Entrée brute de l'annuaire (requête signée) ; RecipientRejected si absente ou refusée."""
        if not ORG_ID.fullmatch(org_id):
            raise RecipientRejected("identifiant d'organisation invalide")
        target = f"/api/v1/directory/organizations/{org_id}"
        try:
            response = self.client.get(self.config.url.rstrip("/") + target, headers=self.headers("GET", target))
        except httpx.HTTPError:
            raise DirectoryUnavailable("annuaire des clés injoignable") from None
        if response.status_code == 404:
            raise RecipientRejected("organisation absente de l'annuaire")
        if response.status_code in (401, 403):
            raise RecipientRejected("annuaire : accès refusé à cette entrée")
        if response.status_code != 200:
            raise DirectoryUnavailable("annuaire des clés indisponible")
        try:
            entry = response.json()
        except ValueError:
            raise DirectoryUnavailable("réponse d'annuaire illisible") from None
        if not isinstance(entry, dict):
            raise DirectoryUnavailable("réponse d'annuaire illisible")
        return entry

    # ---------------------------------------------------------------- US-020 : annuaire et clé propre
    def _call(self, method: str, target: str, body: bytes = b"", extra: dict[str, str] | None = None):
        headers = self.headers(method, target, body)
        headers.update(extra or {})
        try:
            response = self.client.request(method, self.config.url.rstrip("/") + target, content=body or None,
                                           headers=headers)
        except httpx.HTTPError:
            raise DirectoryUnavailable("annuaire des clés injoignable") from None
        if response.status_code >= 500:
            raise DirectoryUnavailable("annuaire des clés indisponible")
        try:
            data = response.json()
        except ValueError:
            raise DirectoryUnavailable("réponse d'annuaire illisible") from None
        if response.status_code >= 400:
            code = data.get("code") if isinstance(data, dict) else None
            raise DirectoryRefused(response.status_code, code if isinstance(code, str) else "")
        return response, data

    def listing(self) -> dict:
        """listDirectory : seules les entrées dont la clé est vérifiée sont retenues, sans PEM."""
        _, data = self._call("GET", "/api/v1/directory/organizations")
        if not isinstance(data, dict) or not isinstance(data.get("items"), list) or _when(data.get("signed_at")) is None:
            raise DirectoryUnavailable("réponse d'annuaire non conforme")
        now, items = self.clock(), []
        for entry in data["items"]:
            org_id = entry.get("org_id") if isinstance(entry, dict) else None
            if not isinstance(org_id, str) or not ORG_ID.fullmatch(org_id):
                continue
            try:
                key = verify_entry(entry, org_id, now)
            except RecipientRejected:
                continue
            items.append({"org_id": key.org_id, "display_name": key.display_name, "kid": key.kid,
                          "fingerprint_sha256": key.fingerprint_sha256, "own": key.org_id == self.config.org_id})
        return {"items": items, "signed_at": data["signed_at"]}

    def own_key(self) -> OwnKey:
        return load_own_key(self.config.encryption_kid, self.config.encryption_public_key_file)

    def own_entry(self) -> dict | None:
        """Entrée publiée pour la clé locale (GET immuable par kid), ou None si elle ne l'est pas encore."""
        own = self.own_key()
        target = f"/api/v1/directory/organizations/{self.config.org_id}/encryption-keys/{own.kid}"
        try:
            _, data = self._call("GET", target)
        except DirectoryRefused as exc:
            if exc.status == 404:
                return None
            raise
        return data if isinstance(data, dict) else None

    def declare(self, operation_id: str, delegation: str, previous_kid=None) -> tuple[dict, bool]:
        """Publication initiale : corps construit ici à partir de la clé provisionnée, signé Ed25519 et
        accompagné du jeton de délégation aud=ztc:admin émis par la passerelle."""
        own = self.own_key()
        body = json.dumps({"operation_id": operation_id, "kid": own.kid, "alg": "RSA-OAEP-256",
                           "public_key_pem": own.public_key_pem, "fingerprint_sha256": own.fingerprint_sha256,
                           **({'previous_kid': previous_kid} if previous_kid is not None else {})},
                          separators=(",", ":")).encode()
        target = f"/api/v1/directory/organizations/{self.config.org_id}/encryption-keys"
        response, data = self._call("POST", target, body, {"Content-Type": "application/json",
                                                           "Idempotency-Key": operation_id,
                                                           "Authorization": f"Bearer {delegation}"})
        if response.status_code != 201 or not isinstance(data, dict) or data.get("fingerprint_sha256") != own.fingerprint_sha256:
            raise DirectoryUnavailable("réponse d'annuaire non conforme")
        return data, response.headers.get("idempotency-replayed") == "true"


def directory_from_env(org_id: str) -> RecipientDirectory:
    url = os.environ.get("DIRECTORY_URL", "").strip()
    if not url:
        return UnconfiguredDirectory()
    coordinator = os.environ.get("DIRECTORY_COORDINATOR_ORG_ID", "").strip()
    kid = os.environ.get("REQUEST_SIGNING_KID", "").strip()
    key_file = os.environ.get("REQUEST_SIGNING_KEY_FILE", "").strip()
    chain_id = os.environ.get("CHAIN_ID", "").strip()
    if not ORG_ID.fullmatch(coordinator) or not KID.fullmatch(kid) or not key_file or not chain_id.isdigit():
        raise ValueError("annuaire : DIRECTORY_COORDINATOR_ORG_ID, REQUEST_SIGNING_KID, REQUEST_SIGNING_KEY_FILE "
                         "et CHAIN_ID sont obligatoires avec DIRECTORY_URL")
    ca = os.environ.get("DIRECTORY_CA_FILE", "").strip()
    enc_file = os.environ.get("ENCRYPTION_PUBLIC_KEY_FILE", "").strip()
    return HttpDirectory(DirectoryConfig(url=url, coordinator_org_id=coordinator, chain_id=int(chain_id),
                                         org_id=org_id, signing_kid=kid, signing_key_file=Path(key_file),
                                         ca_file=Path(ca) if ca else None,
                                         encryption_kid=os.environ.get("ENCRYPTION_KID", "").strip() or None,
                                         encryption_public_key_file=Path(enc_file) if enc_file else None))


# Provisioned identity integration; existing US-020/021 consumer imports remain compatible.
from app.provisioned_directory import BASE, DELEGATION, DirectoryClient, register
