"""Authentification des requêtes d'échange inter-organisations (SCRUM-36 / US-028).

Implémente `Docs/contracts/v1/crypto/request-signing.md` (ADR-001 D8) : signature **Ed25519** des
en-têtes `CTI-Share-*` sur une chaîne canonique de dix lignes. (Le ticket mentionne EIP-191 ; l'ADR
retient Ed25519, avec des clés de signature distinctes des comptes Ethereum : c'est l'ADR qui fait foi.)

Côté client : `sign_headers(...)` produit les six en-têtes d'une requête.
Côté serveur : `ExchangeAuthenticator.verify(...)` applique l'ordre imposé :

1. en-têtes présents et conformes                          → UNAUTHENTICATED
2. |maintenant − date| ≤ fenêtre (120 s)                   → CLOCK_SKEW
3. SHA-256 du corps reçu = en-tête                          → SIGNATURE_INVALID
4. clé (org_id, kid) connue de l'annuaire, en vigueur       → SIGNATURE_INVALID
5. signature vérifiée sur la chaîne **reconstruite** avec le chain_id et l'org_id du serveur
                                                             → SIGNATURE_INVALID
6. nonce jamais vu pendant la rétention (600 s), mémorisé de façon **persistante** (SQLite),
   après la signature pour qu'un tiers ne puisse pas remplir le cache → REPLAY_DETECTED
7. statut **courant** de l'organisation dans le registre = actif → ORG_NOT_ACTIVE ;
   registre ou annuaire indisponible → CHAIN_UNREACHABLE (refus, jamais d'acceptation implicite)

Les messages d'erreur sont génériques : ils ne disent ni quelle étape a échoué au-delà du code, ni si
une publication ou un paquet existe. `install_exchange_auth` protège un préfixe (`/exchange/v1`) d'une
application FastAPI et dépose l'organisation authentifiée dans `request.state.exchange_caller`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ztc_auth.problems import ProblemError, problem_response

DOMAIN = "CTI-SHARE/v1"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_CLOCK_SKEW_S = 120
NONCE_RETENTION_S = 600
ORG_ID = re.compile(r"^0x[0-9a-f]{64}$")
KID = re.compile(r"^[a-z0-9-]{3,64}$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{22}$")
SIGNATURE = re.compile(r"^[A-Za-z0-9_-]{86}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
METHOD = re.compile(r"^[A-Z]{3,7}$")
HEADERS = ("cti-share-org", "cti-share-kid", "cti-share-date", "cti-share-nonce",
           "cti-share-content-sha256", "cti-share-signature")


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_strict(text: str, length: int) -> bytes:
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if len(raw) != length or _b64u(raw) != text:
        raise ValueError("base64url non canonique")
    return raw


def _utc(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def signing_string(*, chain_id: int, org_id: str, kid: str, recipient_org_id: str, method: str,
                   target: str, content_sha256: str, date: str, nonce: str) -> bytes:
    """Chaîne canonique (dix lignes, sans saut de ligne final). Un champ contenant `\\n` est refusé."""
    fields = [DOMAIN, str(int(chain_id)), org_id, kid, recipient_org_id, method.upper(), target,
              content_sha256, date, nonce]
    if any("\n" in f or "\r" in f for f in fields):
        raise ValueError("champ multiligne interdit")
    return "\n".join(fields).encode("utf-8")


# ------------------------------------------------------------------ client
def sign_headers(private_key: Ed25519PrivateKey, *, chain_id: int, org_id: str, kid: str,
                 recipient_org_id: str, method: str, target: str, body: bytes = b"",
                 now: Optional[datetime] = None, nonce: Optional[str] = None) -> dict[str, str]:
    """En-têtes `CTI-Share-*` d'une requête ; nonce de 16 octets CSPRNG par défaut."""
    if not ORG_ID.fullmatch(org_id) or not ORG_ID.fullmatch(recipient_org_id) or not KID.fullmatch(kid):
        raise ValueError("org_id, destinataire ou kid invalide")
    if not target.startswith("/") or "://" in target:
        raise ValueError("cible : chemin + query sans schéma ni hôte")
    date = _utc(now or datetime.now(timezone.utc))
    nonce = nonce or _b64u(os.urandom(16))
    digest = hashlib.sha256(body).hexdigest()
    message = signing_string(chain_id=chain_id, org_id=org_id, kid=kid, recipient_org_id=recipient_org_id,
                             method=method, target=target, content_sha256=digest, date=date, nonce=nonce)
    return {"CTI-Share-Org": org_id, "CTI-Share-Kid": kid, "CTI-Share-Date": date, "CTI-Share-Nonce": nonce,
            "CTI-Share-Content-SHA256": digest, "CTI-Share-Signature": _b64u(private_key.sign(message))}


# ------------------------------------------------------------------ dépendances du serveur
class SigningKeys(Protocol):
    """Clés Ed25519 publiées dans l'annuaire authentifié (US-020)."""

    def key(self, org_id: str, kid: str, now: datetime) -> Optional[Ed25519PublicKey]:
        """Clé en vigueur, `None` si inconnue ou révoquée ; lève une exception si l'annuaire est injoignable."""


class OrgStatus(Protocol):
    """Statut courant dans `OrganizationRegistry` (US-025 : getOrgStatus)."""

    def status(self, org_id: str) -> str:
        """`active`, `suspended`… ; lève une exception si le registre est injoignable."""


class NonceStore:
    """Nonces consommés par organisation, persistés en SQLite : un rejeu reste refusé après redémarrage."""

    def __init__(self, path: Path, retention_s: int = NONCE_RETENTION_S) -> None:
        self.path = Path(path)
        self.retention_s = retention_s
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        db = self._db()
        try:
            db.execute("CREATE TABLE IF NOT EXISTS exchange_nonces (org_id TEXT NOT NULL, nonce TEXT NOT NULL, "
                       "expires REAL NOT NULL, PRIMARY KEY (org_id, nonce))")
        finally:
            db.close()

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, org_id: str, nonce: str, now: float) -> None:
        """Mémorise le couple ou lève REPLAY_DETECTED ; atomique entre processus (clé primaire)."""
        with self._lock:
            db = self._db()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM exchange_nonces WHERE expires <= ?", (now,))
                try:
                    db.execute("INSERT INTO exchange_nonces VALUES (?, ?, ?)", (org_id, nonce, now + self.retention_s))
                except sqlite3.IntegrityError:
                    db.execute("ROLLBACK")
                    raise ProblemError("REPLAY_DETECTED") from None
                db.execute("COMMIT")
            except sqlite3.Error:
                raise ProblemError("INTERNAL", "Stockage des nonces indisponible.") from None
            finally:
                db.close()


@dataclass(frozen=True)
class ExchangeCaller:
    """Organisation authentifiée d'une requête d'échange."""

    org_id: str
    kid: str
    nonce: str
    date: str


class ExchangeAuthenticator:
    def __init__(self, *, chain_id: int, self_org_id: str, keys: SigningKeys, registry: OrgStatus,
                 nonces: NonceStore, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 max_skew_s: int = MAX_CLOCK_SKEW_S) -> None:
        if not ORG_ID.fullmatch(self_org_id):
            raise ValueError("org_id du serveur invalide")
        if nonces.retention_s < 2 * max_skew_s:
            raise ValueError("la rétention des nonces doit couvrir au moins deux fenêtres d'horloge")
        self.chain_id, self.self_org_id = int(chain_id), self_org_id
        self.keys, self.registry, self.nonces, self.clock, self.max_skew_s = keys, registry, nonces, clock, max_skew_s

    def verify(self, method: str, target: str, headers, body: bytes) -> ExchangeCaller:
        h = {k.lower(): v for k, v in dict(headers).items()}
        values = [h.get(name, "") for name in HEADERS]
        org, kid, date_text, nonce, content_sha256, signature = values
        # 1. forme des en-têtes
        if (not ORG_ID.fullmatch(org) or not KID.fullmatch(kid) or not DATE.fullmatch(date_text)
                or not NONCE.fullmatch(nonce) or not SHA256_HEX.fullmatch(content_sha256)
                or not SIGNATURE.fullmatch(signature) or not METHOD.fullmatch(method.upper())):
            raise ProblemError("UNAUTHENTICATED")
        try:
            _b64u_strict(nonce, 16)
            raw_signature = _b64u_strict(signature, 64)
            date = datetime.strptime(date_text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            raise ProblemError("UNAUTHENTICATED") from None
        # 2. fraîcheur
        now = self.clock()
        if abs((now - date).total_seconds()) > self.max_skew_s:
            raise ProblemError("CLOCK_SKEW")
        # 3. corps
        if not hmac.compare_digest(hashlib.sha256(body).hexdigest(), content_sha256):
            raise ProblemError("SIGNATURE_INVALID")
        # 4. clé de l'annuaire
        try:
            public = self.keys.key(org, kid, now)
        except ProblemError:
            raise
        except Exception:  # noqa: BLE001 - annuaire injoignable : refus
            raise ProblemError("CHAIN_UNREACHABLE", "Annuaire indisponible : requête refusée.") from None
        if not isinstance(public, Ed25519PublicKey):
            raise ProblemError("SIGNATURE_INVALID")
        # 5. signature sur la chaîne reconstruite (chain_id et destinataire du serveur)
        try:
            message = signing_string(chain_id=self.chain_id, org_id=org, kid=kid, recipient_org_id=self.self_org_id,
                                     method=method, target=target, content_sha256=content_sha256,
                                     date=date_text, nonce=nonce)
            public.verify(raw_signature, message)
        except (InvalidSignature, ValueError):
            raise ProblemError("SIGNATURE_INVALID") from None
        # 6. rejeu (après la signature)
        self.nonces.reserve(org, nonce, now.timestamp())
        # 7. statut courant
        try:
            status = self.registry.status(org)
        except ProblemError as exc:
            if exc.code == "NOT_FOUND":
                raise ProblemError("ORG_NOT_ACTIVE") from None
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : requête refusée.") from None
        except Exception:  # noqa: BLE001
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : requête refusée.") from None
        if status != "active":
            raise ProblemError("ORG_NOT_ACTIVE")
        return ExchangeCaller(org_id=org, kid=kid, nonce=nonce, date=date_text)


def install_exchange_auth(app, authenticator: ExchangeAuthenticator, *, prefix: str = "/exchange/v1") -> None:
    """Middleware : toute requête sous `prefix` doit être signée ; sinon réponse RFC 9457 générique."""

    @app.middleware("http")
    async def exchange_auth(request, call_next):
        path = request.url.path
        if path == prefix or path.startswith(prefix + "/"):
            target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            body = await request.body()
            try:
                request.state.exchange_caller = authenticator.verify(request.method, target, request.headers, body)
            except ProblemError as exc:
                return problem_response(exc.code, exc.detail, instance=path)
        return await call_next(request)


def current_exchange_caller(request) -> ExchangeCaller:
    caller = getattr(request.state, "exchange_caller", None)
    if not isinstance(caller, ExchangeCaller):
        raise ProblemError("UNAUTHENTICATED")
    return caller


def unix_now() -> float:
    return time.time()
