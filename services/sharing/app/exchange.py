"""API d'échange producteur : servir uniquement le paquet d'une publication autorisée (SCRUM-40 / US-029).

Routes (exchange.openapi.yaml, `x-roles: org:recipient`) :

    GET /exchange/v1/publications/{publication_id}/versions/{version}/package
    GET /exchange/v1/publications/{publication_id}/versions/{version}/key-envelope

Chaque requête est d'abord authentifiée par `ztc_auth.exchange` (US-028) : signature Ed25519 avec une
clé de l'annuaire du coordinateur, fraîcheur, nonce persistant, organisation demandeuse **active** dans
le registre. Puis, avant toute transmission, `ExchangeService` relit dans le registre (US-025) :

1. la preuve de la version : publication de **cette** organisation, sinon NOT_FOUND ;
2. le demandeur parmi les destinataires **courants**, sinon ACCESS_DENIED (aucune métadonnée) ;
3. la version non retirée, sinon PACKAGE_UNAVAILABLE ;
4. le paquet stocké, confirmé, à l'empreinte du registre, sinon PACKAGE_UNAVAILABLE.

Registre ou annuaire illisible : CHAIN_UNREACHABLE, jamais une transmission par défaut. Le paquet est
transmis en flux ; seule l'enveloppe du demandeur est rendue. Les journaux ne portent que des
références (publication, version, organisation, résultat), jamais le contenu ni une clé.
"""
from __future__ import annotations

import base64
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Iterator

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ztc_auth import ProblemError
from ztc_auth.observability import trace_headers

from app import envelopes, packets
from app.directory import DirectoryUnavailable, RecipientRejected
from app.storage import StorageError

PREFIX = "/exchange/v1"
PACKAGE_PATH = PREFIX + "/publications/{publication_id}/versions/{version}/package"
ENVELOPE_PATH = PREFIX + "/publications/{publication_id}/versions/{version}/key-envelope"
BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
VERSION = re.compile(r"^[1-9][0-9]{0,4}$")
CHUNK = 64 * 1024
log = logging.getLogger("ztc.sharing.exchange")


# ------------------------------------------------------------------ registre (service blockchain)
class ChainReader:
    """Lectures du registre via le service blockchain de la même organisation (jeton `service:sharing`)."""

    def __init__(self, base_url: str, issuer, *, timeout: float = 5.0, transport=None):
        self.base_url, self.issuer = base_url.rstrip("/"), issuer
        self.client = httpx.Client(timeout=httpx.Timeout(timeout, connect=2.0), transport=transport,
                                   follow_redirects=False, trust_env=False)

    def _get(self, path: str) -> dict:
        try:
            response = self.client.get(self.base_url + path, headers={
                "Authorization": f"Bearer {self.issuer.issue('blockchain')}", "Accept": "application/json", **trace_headers()})
        except httpx.HTTPError:
            raise ProblemError("CHAIN_UNREACHABLE", "Registre injoignable : transmission refusée.") from None
        if response.status_code == 404:
            raise ProblemError("NOT_FOUND")
        if response.status_code != 200:
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : transmission refusée.")
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre illisible : transmission refusée.")
        return data

    def status(self, org_id: str) -> str:
        """`OrgStatus` d'US-028 : statut courant de l'organisation demandeuse."""
        return str(self._get(f"/api/v1/chain/organizations/{org_id}").get("status", ""))

    def proof(self, publication_id: str, version: int) -> dict:
        return self._get(f"/api/v1/chain/proofs/{publication_id}/versions/{version}")

    def history(self, publication_id: str) -> dict:
        return self._get(f"/api/v1/chain/proofs/{publication_id}/history")

    def assessments(self, publication_id: str, version: int) -> dict:
        return self._get(f"/api/v1/chain/proofs/{publication_id}/versions/{version}/assessments")

    def candidates(self, recipient: str) -> dict:
        """US-030 : références candidates de l'index (listIndexedPublications) ; droits à relire avec proof()."""
        return self._get(f"/internal/chain/index/publications?recipient={recipient}")


class UnconfiguredChain:
    def status(self, org_id: str) -> str:
        raise ProblemError("CHAIN_UNREACHABLE", "Registre non configuré : transmission refusée.")

    def proof(self, publication_id: str, version: int) -> dict:
        raise ProblemError("CHAIN_UNREACHABLE", "Registre non configuré : transmission refusée.")

    def candidates(self, recipient: str) -> dict:
        raise ProblemError("CHAIN_UNREACHABLE", "Registre non configuré.")


# ------------------------------------------------------------------ clés de signature (annuaire)
def _when(value: object) -> datetime | None:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z", value):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class DirectorySigningKeys:
    """`SigningKeys` d'US-028 : clé Ed25519 (org, kid) en vigueur dans l'annuaire du coordinateur.

    Une courte mise en cache (60 s) évite d'interroger l'annuaire à chaque requête ; une clé révoquée
    cesse d'être acceptée au plus tard à l'expiration du cache.
    """

    def __init__(self, directory, *, ttl_s: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.directory, self.ttl_s, self.clock = directory, ttl_s, clock
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._lock = threading.Lock()

    def _entry(self, org_id: str) -> dict | None:
        now = self.clock()
        with self._lock:
            cached = self._cache.get(org_id)
            if cached and now - cached[0] < self.ttl_s:
                return cached[1]
        try:
            entry = self.directory.entry(org_id)
        except RecipientRejected:
            entry = None  # absente ou refusée : aucune clé, la requête sera SIGNATURE_INVALID
        except DirectoryUnavailable:
            raise ProblemError("CHAIN_UNREACHABLE", "Annuaire indisponible : requête refusée.") from None
        with self._lock:
            self._cache[org_id] = (now, entry)
        return entry

    def key(self, org_id: str, kid: str, now: datetime) -> Ed25519PublicKey | None:
        entry = self._entry(org_id)
        if not isinstance(entry, dict) or entry.get("org_id") != org_id:
            return None
        for item in entry.get("request_signing_keys") or []:
            if not isinstance(item, dict) or item.get("kid") != kid or item.get("alg") != "Ed25519":
                continue
            not_before, revoked = _when(item.get("not_before")), item.get("revoked_at")
            if not_before is None or not_before > now:
                return None
            if revoked is not None and (_when(revoked) or now) <= now:
                return None
            try:
                raw = base64.urlsafe_b64decode(str(item.get("public_key", "")) + "=")
                return Ed25519PublicKey.from_public_bytes(raw) if len(raw) == 32 else None
            except (ValueError, TypeError):
                return None
        return None


# ------------------------------------------------------------------ contrôle avant transmission
@dataclass(frozen=True)
class Authorized:
    publication_id: str
    version: int
    ciphertext_hash: str
    tx_hash: str | None


class ExchangeService:
    def __init__(self, *, org_id: str, store, chain, recipient_access=None):
        self.org_id, self.store, self.chain = org_id, store, chain
        self.recipient_access = recipient_access

    @staticmethod
    def _reference(publication_id: str, version: str) -> tuple[str, int]:
        if not BYTES32.fullmatch(publication_id or "") or not VERSION.fullmatch(version or "") or int(version) > 65535:
            raise ProblemError("NOT_FOUND")
        return publication_id, int(version)

    def authorize(self, caller_org: str, publication_id: str, version: str) -> Authorized:
        publication_id, number = self._reference(publication_id, version)
        try:
            proof = self.chain.proof(publication_id, number)
        except ProblemError as exc:
            if exc.code == "NOT_FOUND":
                raise ProblemError("NOT_FOUND") from None
            raise ProblemError("CHAIN_UNREACHABLE", "Droits de la publication illisibles : transmission refusée.") from None
        recipients = proof.get("recipients")
        if (proof.get("publication_id") != publication_id or proof.get("version") != number
                or not isinstance(recipients, list) or proof.get("status") not in ("active", "withdrawn")
                or not BYTES32.fullmatch(str(proof.get("ciphertext_hash", "")))):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve incohérente : transmission refusée.")
        if proof.get("author_org_id") != self.org_id:
            raise ProblemError("NOT_FOUND")  # publication d'une autre organisation : rien à servir ici
        if caller_org not in recipients:
            raise ProblemError("ACCESS_DENIED", "Organisation non destinataire de cette version.")
        if proof["status"] != "active":
            raise ProblemError("PACKAGE_UNAVAILABLE", "Version retirée par le producteur.")
        tx = proof.get("tx") if isinstance(proof.get("tx"), dict) else {}
        return Authorized(publication_id, number, proof["ciphertext_hash"], tx.get("tx_hash"))

    def package(self, caller_org: str, publication_id: str, version: str) -> tuple[Authorized, bytes]:
        allowed = self.authorize(caller_org, publication_id, version)
        try:
            stored = self.store.get(allowed.publication_id, allowed.version)
        except StorageError:
            raise ProblemError("PACKAGE_UNAVAILABLE", "Paquet indisponible chez le producteur.") from None
        # Empreinte relue dans le stockage ET recalculée sur les octets : elles doivent égaler le registre.
        if (stored.state != "confirmed" or stored.sha256 != allowed.ciphertext_hash
                or packets.fingerprint(stored.blob) != allowed.ciphertext_hash):
            raise ProblemError("PACKAGE_UNAVAILABLE", "Paquet indisponible chez le producteur.")
        return allowed, stored.blob

    def envelope(self, caller_org: str, publication_id: str, version: str) -> dict:
        allowed, _ = self.package(caller_org, publication_id, version)  # mêmes contrôles, paquet compris
        try:
            env = (self.recipient_access.envelope(allowed.publication_id, allowed.version, caller_org)
                   if self.recipient_access is not None else None)
            if env is None:
                env = envelopes.load_envelope(self.store, allowed.publication_id, allowed.version, caller_org)
        except (StorageError, packets.PacketError, sqlite3.Error):
            raise ProblemError("PACKAGE_UNAVAILABLE", "Enveloppe indisponible chez le producteur.") from None
        return env.manifest_entry()


def chunks(blob: bytes) -> Iterator[bytes]:
    view = memoryview(blob)
    for start in range(0, len(view), CHUNK):
        yield bytes(view[start:start + CHUNK])


def audit(route: str, caller_org: str, publication_id: str, version: str, outcome: str) -> None:
    """Références uniquement : ni contenu, ni clé, ni empreinte de clé."""
    log.info("echange route=%s demandeur=%s publication=%s version=%s resultat=%s", route, caller_org[:18],
             publication_id[:18] if BYTES32.fullmatch(publication_id or "") else "invalide",
             version if VERSION.fullmatch(version or "") else "invalide", outcome)
