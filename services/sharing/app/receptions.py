"""Réception : récupérer, vérifier et prévisualiser un paquet reçu (SCRUM-42 / US-031).

    POST /api/v1/sharing/receptions                      (startReception, contributor/org_admin)
    GET  /api/v1/sharing/receptions/{import_id}          (getReception, reader+)
    GET  /api/v1/sharing/receptions/{import_id}/preview  (getReceptionPreview, reader+)

Déroulé, dans cet ordre, avant tout affichage de contenu :

1. preuve **confirmée** relue dans le registre (US-025) : mon organisation parmi les destinataires courants,
   version active ; le producteur est l'auteur de la preuve ;
2. point d'échange du producteur lu dans l'annuaire, requêtes **signées** (US-028) vers l'API d'échange (US-029) :
   paquet puis enveloppe → `fetched` ;
3. SHA-256 recalculé sur les octets reçus **avant** déchiffrement = empreinte du registre (sinon HASH_MISMATCH) ;
   enveloppe adressée à mon organisation, clé déballée avec mon trousseau local (sinon DECRYPT_FAILED) ;
   déchiffrement AES-GCM lié au contexte (publication, version, producteur), clair canonique et conforme
   (sinon DECRYPT_FAILED / FORMAT_INVALID) → `verified`.

Un refus fige la tâche en `rejected` avec un code du contrat, sans contenu partiel. Le paquet chiffré et
l'enveloppe vérifiés sont conservés localement (jamais le clair) ; la prévisualisation les redéchiffre à la
demande. Producteur injoignable ou registre illisible : 503 et la tâche reste `discovered`, reprise avec la même
clé d'idempotence. `auto_import` est accepté mais l'import MISP relève d'US-032 : la tâche s'arrête à `verified`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import threading
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit
import ssl

import httpx
from ztc_auth import ProblemError
from ztc_auth.observability import trace_headers, trace_task
from ztc_auth.exchange import sign_headers

from app import envelopes, packets
from app.directory import DirectoryUnavailable, RecipientRejected
from app.version_updates import compare_snapshots

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
REJECTIONS = {"ACCESS_DENIED", "HASH_MISMATCH", "DECRYPT_FAILED", "FORMAT_INVALID", "ORG_NOT_ACTIVE",
              "PACKAGE_UNAVAILABLE"}
MAX_ENVELOPE_BYTES = 4096
UUID_ANY = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
log = logging.getLogger("ztc.sharing.receptions")
SCHEMA = """
CREATE TABLE IF NOT EXISTS receptions (
    import_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL,
    publication_id TEXT NOT NULL, version INTEGER NOT NULL, producer_org_id TEXT NOT NULL,
    state TEXT NOT NULL, verification TEXT, rejection TEXT, proof TEXT, requested_by TEXT,
    auto_import INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
"""
IMPORT_COLUMNS = {"misp_event_uuid": "TEXT", "previous_import_id": "TEXT", "import_operation_id": "TEXT"}  # US-032


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Rejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(code)
        self.code, self.message = code, message


# ------------------------------------------------------------------ client d'échange signé
@dataclass(frozen=True)
class RequestSigner:
    org_id: str
    kid: str
    private_key: object
    chain_id: int


class ExchangeClient:
    """Requêtes GET signées (US-028) vers l'API d'échange d'un producteur (US-029)."""

    def __init__(self, signer_source: Callable[[], RequestSigner], *, transport=None, timeout: float = 15.0,
                 ca_file: str | None = None):
        self.signer_source, self.transport, self.timeout = signer_source, transport, timeout
        self.ca_file = ca_file

    def get(self, endpoint: str, producer_org_id: str, target: str, limit: int) -> tuple[int, bytes, dict]:
        # Refuse HTTP même si l'appelant contourne la lecture d'annuaire.
        try:
            origin = urlsplit(endpoint)
            valid = (origin.scheme == "https" and origin.hostname and not origin.username and not origin.password
                     and not origin.query and not origin.fragment and origin.path in ("", "/")
                     and (origin.port is None or 1 <= origin.port <= 65535)
                     and not any(c.isspace() for c in endpoint))
        except ValueError:
            valid = False
        if not valid:
            raise ProblemError("PRODUCER_UNAVAILABLE", "Une origine HTTPS valide est requise.")
        signer = self.signer_source()
        headers = sign_headers(signer.private_key, chain_id=signer.chain_id, org_id=signer.org_id, kid=signer.kid,
                               recipient_org_id=producer_org_id, method="GET", target=target)
        headers["Accept"] = "application/octet-stream, application/json"
        headers.update(trace_headers())
        try:
            verify = ssl.create_default_context(cafile=self.ca_file)
            with httpx.Client(transport=self.transport, verify=verify, trust_env=False, follow_redirects=False,
                              timeout=httpx.Timeout(self.timeout, connect=3.0)) as client:
                with client.stream("GET", endpoint.rstrip("/") + target, headers=headers) as response:
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        raw.extend(chunk)
                        if len(raw) > limit:
                            raise Rejected("FORMAT_INVALID", "Réponse du producteur trop volumineuse.")
                    return response.status_code, bytes(raw), dict(response.headers)
        except (httpx.HTTPError, OSError):
            raise ProblemError("PRODUCER_UNAVAILABLE", "Producteur injoignable : réessayez plus tard.") from None


def _producer_problem(status: int, body: bytes) -> Exception:
    try:
        code = json.loads(body).get("code")
    except (ValueError, AttributeError):
        code = None
    if status == 410 or code == "PACKAGE_UNAVAILABLE":
        return Rejected("PACKAGE_UNAVAILABLE", "Le producteur signale le paquet indisponible ou retiré.")
    if code == "ORG_NOT_ACTIVE":
        return Rejected("ORG_NOT_ACTIVE", "Le producteur considère notre organisation comme inactive.")
    if status in (403, 404) or code in ("ACCESS_DENIED", "NOT_FOUND"):
        return Rejected("ACCESS_DENIED", "Le producteur refuse de transmettre ce paquet.")
    return ProblemError("PRODUCER_UNAVAILABLE", "Le producteur n'a pas pu servir le paquet : réessayez plus tard.")


# ------------------------------------------------------------------ stockage local des réceptions
class ReceptionStore:
    def __init__(self, data_dir: Path):
        self.root = Path(data_dir) / "receptions"
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = Path(data_dir) / "receptions.sqlite3"
        self._lock = threading.Lock()
        with closing(self._db()) as db, db:
            db.executescript(SCHEMA)
            present = {r["name"] for r in db.execute("PRAGMA table_info(receptions)")}
            for name, kind in IMPORT_COLUMNS.items():
                if name not in present:
                    db.execute(f"ALTER TABLE receptions ADD COLUMN {name} {kind}")

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def claim(self, operation_id: str, request_hash: str, row: dict) -> tuple[dict, bool]:
        with self._lock, closing(self._db()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute("SELECT * FROM receptions WHERE operation_id = ?", (operation_id,)).fetchone()
                if existing is not None:
                    db.execute("COMMIT")
                    if existing["request_hash"] != request_hash:
                        raise ProblemError("IDEMPOTENCY_CONFLICT")
                    return dict(existing), False
                now = _now()
                values = {**row, "operation_id": operation_id, "request_hash": request_hash, "state": "discovered",
                          "created_at": now, "updated_at": now}
                db.execute(f"INSERT INTO receptions ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                           tuple(values.values()))
                db.execute("COMMIT")
                return values, True
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def by_operation(self, operation_id: str) -> dict | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT * FROM receptions WHERE operation_id = ?", (operation_id,)).fetchone()
        return dict(row) if row else None

    def recent(self, publication_id: str, version: int) -> list[dict]:
        with closing(self._db()) as db:
            rows = db.execute("SELECT * FROM receptions WHERE publication_id=? AND version=? "
                              "ORDER BY created_at DESC, rowid DESC LIMIT 100", (publication_id, version)).fetchall()
        return [public(dict(row)) for row in rows]

    def previous_import(self, row: dict) -> dict | None:
        """Dernière version antérieure déjà importée de la même publication du même producteur."""
        with closing(self._db()) as db:
            found = db.execute(
                "SELECT * FROM receptions WHERE publication_id = ? AND producer_org_id = ? AND version < ? "
                "AND state = 'imported' ORDER BY version DESC, created_at ASC, rowid ASC LIMIT 1",
                (row["publication_id"], row["producer_org_id"], row["version"])).fetchone()
        return dict(found) if found else None

    def imported_version(self, row: dict) -> dict | None:
        with closing(self._db()) as db:
            found = db.execute("SELECT * FROM receptions WHERE publication_id = ? AND producer_org_id = ? "
                               "AND version = ? AND state = 'imported' LIMIT 1",
                               (row["publication_id"], row["producer_org_id"], row["version"])).fetchone()
        return dict(found) if found else None

    def get(self, import_id: str) -> dict | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT * FROM receptions WHERE import_id = ?", (import_id,)).fetchone()
        return dict(row) if row else None

    def update(self, import_id: str, **fields) -> dict:
        fields["updated_at"] = _now()
        with self._lock, closing(self._db()) as db, db:
            db.execute(f"UPDATE receptions SET {', '.join(f'{k} = ?' for k in fields)} WHERE import_id = ?",
                       (*fields.values(), import_id))
        return self.get(import_id)

    def _dir(self, import_id: str) -> Path:
        if not UUID4.fullmatch(import_id):
            raise ValueError("import_id invalide")
        return self.root / import_id

    def save_material(self, import_id: str, blob: bytes, envelope: dict) -> None:
        folder = self._dir(import_id)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        folder.chmod(0o700)
        for name, data in (("packet.cti1", blob), ("envelope.json", json.dumps(envelope).encode())):
            tmp = folder / (name + ".tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(tmp, flags, 0o600), "wb") as handle:
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), 0o600)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, folder / name)

    def load_material(self, import_id: str) -> tuple[bytes, dict]:
        folder = self._dir(import_id)
        return (folder / "packet.cti1").read_bytes(), json.loads((folder / "envelope.json").read_text("utf-8"))

    def discard_material(self, import_id: str) -> None:
        folder = self._dir(import_id)
        for name in ("packet.cti1", "envelope.json", "packet.cti1.tmp", "envelope.json.tmp"):
            try:
                (folder / name).unlink()
            except FileNotFoundError:
                pass


def public(row: dict) -> dict:
    """Vue `import.schema.json` (sans hash de requête ni preuve interne)."""
    out = {"import_id": row["import_id"], "operation_id": row["operation_id"], "publication_id": row["publication_id"],
           "version": row["version"], "producer_org_id": row["producer_org_id"], "state": row["state"],
           "updated_at": row["updated_at"]}
    if row.get("verification"):
        out["verification"] = json.loads(row["verification"])
    if row.get("rejection"):
        out["rejection"] = json.loads(row["rejection"])
    if row.get("requested_by"):
        out["requested_by"] = row["requested_by"]
    if row.get("misp_event_uuid"):
        out["misp_event_uuid"] = row["misp_event_uuid"]
    if row.get("previous_import_id"):
        out["previous_import_id"] = row["previous_import_id"]
    return out


# ------------------------------------------------------------------ orchestration
class Receiver:
    def __init__(self, *, org_id: str, store: ReceptionStore, chain, directory, client: ExchangeClient,
                 keyring: Callable[[], envelopes.KeyRing], cti=None):
        self.org_id, self.store, self.chain, self.directory = org_id, store, chain, directory
        self.client, self.keyring, self.cti = client, keyring, cti
        self._import_lock = threading.RLock()

    @staticmethod
    def parse(body: object) -> dict:
        if not isinstance(body, dict) or not set(body) <= {"publication_id", "version", "auto_import"}:
            raise ProblemError("VALIDATION_FAILED", "Champs attendus : publication_id, version, auto_import.")
        pub, version, auto = body.get("publication_id"), body.get("version"), body.get("auto_import", False)
        if not isinstance(pub, str) or not BYTES32.fullmatch(pub):
            raise ProblemError("VALIDATION_FAILED", errors=[{"pointer": "/publication_id", "message": "bytes32 attendu"}])
        if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 65535:
            raise ProblemError("VALIDATION_FAILED", errors=[{"pointer": "/version", "message": "1 à 65535"}])
        if not isinstance(auto, bool):
            raise ProblemError("VALIDATION_FAILED", errors=[{"pointer": "/auto_import", "message": "booléen"}])
        return {"publication_id": pub, "version": version, "auto_import": auto}

    def _proof(self, pub: str, version: int) -> dict:
        try:
            proof = self.chain.proof(pub, version)
        except ProblemError as exc:
            if exc.code == "NOT_FOUND":
                raise ProblemError("NOT_FOUND", "Aucune preuve confirmée pour cette référence.") from None
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : réception non commencée.") from None
        if (not isinstance(proof, dict) or proof.get("publication_id") != pub or proof.get("version") != version
                or not BYTES32.fullmatch(str(proof.get("ciphertext_hash", "")))
                or not BYTES32.fullmatch(str(proof.get("author_org_id", "")))
                or not isinstance(proof.get("recipients"), list)):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve incohérente : réception non commencée.")
        if self.org_id not in proof["recipients"] or proof["author_org_id"] == self.org_id:
            raise ProblemError("NOT_FOUND", "Aucune preuve confirmée pour cette référence.")  # pas d'énumération
        return proof

    @trace_task("operation", position=1)
    def start(self, principal, operation_id: str, body: object) -> tuple[dict, bool]:
        with self._import_lock:
            return self._start(principal, operation_id, body)

    def _start(self, principal, operation_id: str, body: object) -> tuple[dict, bool]:
        if operation_id is None or not UUID4.fullmatch(operation_id):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key : UUID v4 attendu.",
                               errors=[{"pointer": "/headers/Idempotency-Key", "message": "UUID v4"}])
        request = self.parse(body)
        request_hash = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
        existing = self.store.by_operation(operation_id)
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise ProblemError("IDEMPOTENCY_CONFLICT")
            if existing["state"] not in ("discovered", "fetched"):
                return public(existing), True
        proof = self._proof(request["publication_id"], request["version"])
        row, created = self.store.claim(operation_id, request_hash, {
            "import_id": str(uuid.uuid4()), "publication_id": request["publication_id"],
            "version": request["version"], "producer_org_id": proof["author_org_id"],
            "requested_by": getattr(principal, "user_id", None), "auto_import": int(request["auto_import"]),
            "proof": json.dumps(proof)})
        if telemetry := getattr(self, "telemetry", None):
            telemetry.bind("import", row["import_id"])
            telemetry.emit("reception_started", kind="import", reference=row["import_id"], state=row["state"])
            telemetry.emit("received_publication", kind="publication", reference=row["publication_id"])
            telemetry.emit("proof_transaction", kind="transaction", reference=(proof.get("tx") or {}).get("tx_hash"))
        if row["state"] in ("discovered", "fetched"):
            row = self._run(row, proof)
            if row["state"] == "verified" and row["auto_import"]:
                try:  # import automatique : un échec laisse la tâche `verified`, reprise par confirmImport
                    row = self._import(row, operation_id)
                except ProblemError as exc:
                    log.warning("import automatique differe import=%s code=%s", row["import_id"][:8], exc.code)
        return public(row), not created

    @trace_task("import", position=1)
    def resume(self, principal, import_id: str) -> dict:
        with self._import_lock:
            row = self.get(import_id)
            if row["state"] == "imported":
                return public(row)  # aucune nouvelle transmission ou écriture
            proof = self._current(row)  # droits et statuts COURANTS, avant le réseau
            self.store.discard_material(import_id)
            row = self.store.update(import_id, state="discovered", verification=None, rejection=None)
            row = self._run(row, proof)  # nouvelles signatures/nonces, jamais de copie partielle réutilisée
            if row["state"] == "verified" and row["auto_import"]:
                row = self._import(row, row.get("import_operation_id") or row["operation_id"])
            return public(row)

    # ------------------------------------------------------------ import MISP (US-032)
    @trace_task("import", position=1)
    def confirm_import(self, principal, import_id: str, operation_id: str | None, acceptance: object = None) -> tuple[dict, bool]:
        if operation_id is None or not UUID4.fullmatch(operation_id):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key : UUID v4 attendu.",
                               errors=[{"pointer": "/headers/Idempotency-Key", "message": "UUID v4"}])
        row = self.get(import_id)
        if row["state"] == "imported":
            if row.get("import_operation_id") not in (None, operation_id):
                log.info("import deja realise import=%s : meme evenement renvoye", import_id[:8])
            return public(row), True  # même événement logique, aucune nouvelle écriture
        if row["state"] != "verified":
            raise ProblemError("CONFLICT", "Seule une réception vérifiée peut être importée.")
        if acceptance is not None and (not isinstance(acceptance, dict)
                or set(acceptance) - {"accept_update", "previous_import_id"}
                or type(acceptance.get("accept_update")) is not bool
                or not UUID4.fullmatch(str(acceptance.get("previous_import_id", "")))):
            raise ProblemError("VALIDATION_FAILED", "Accord attendu : accept_update et previous_import_id.")
        return public(self._import(row, operation_id, acceptance)), False

    def _import(self, row: dict, operation_id: str, acceptance: dict | None = None) -> dict:
        with self._import_lock:
            row = self.get(row["import_id"])
            if row["state"] == "imported":
                return row
            return self._write_import(row, operation_id, acceptance)

    def _write_import(self, row: dict, operation_id: str, acceptance: dict | None) -> dict:
        import_id = row["import_id"]
        cti = self.cti() if callable(self.cti) else self.cti
        if cti is None:
            raise ProblemError("MISP_UNREACHABLE", "Service CTI non configuré : rien n'a été importé.")
        proof = self._current(row)
        try:  # le clair n'est jamais conservé : il est reproduit à partir de la copie vérifiée
            blob, envelope = self.store.load_material(import_id)
            verification = self._verify(blob, envelope, proof)
            clear = self._open(blob, envelope, proof)
        except (Rejected, OSError, ValueError):
            raise ProblemError("CONFLICT", "Copie locale absente ou altérée : relancez la réception.") from None
        previous = self.store.previous_import(row)
        existing = self.store.imported_version(row)
        if existing is not None:
            return self.store.update(import_id, state="imported", misp_event_uuid=existing["misp_event_uuid"],
                                     previous_import_id=existing.get("previous_import_id"), import_operation_id=operation_id)
        if previous is not None:
            if not acceptance or acceptance.get("accept_update") is not True or acceptance.get("previous_import_id") != previous["import_id"]:
                raise ProblemError("CONFLICT", "Comparez et acceptez explicitement la correction liée à la version importée.")
            previous_proof = self._current(previous)
            try:
                old_blob, old_envelope = self.store.load_material(previous["import_id"])
                self._verify(old_blob, old_envelope, previous_proof)
                self._open(old_blob, old_envelope, previous_proof)
            except (Rejected, OSError, ValueError):
                raise ProblemError("CONFLICT", "Copie précédente absente ou altérée : comparaison à refaire.") from None
        result = cti.write_import({
            "plaintext": clear, "previous_misp_event_uuid": previous["misp_event_uuid"] if previous else None,
            "ciphertext_sha256": verification["computed_sha256"]})
        if not UUID_ANY.fullmatch(str(result.get("misp_event_uuid", ""))):
            raise ProblemError("INTERNAL", "Réponse inattendue du service CTI.")
        log.info("import misp import=%s deja=%s", import_id[:8], result["already_imported"])
        return self.store.update(import_id, state="imported", misp_event_uuid=result["misp_event_uuid"],
                                 previous_import_id=previous["import_id"] if previous else None,
                                 import_operation_id=operation_id)

    def _run(self, row: dict, proof: dict) -> dict:
        import_id = row["import_id"]
        try:
            if proof.get("status") != "active":
                raise Rejected("PACKAGE_UNAVAILABLE", "Version retirée par le producteur.")
            blob, envelope = self._fetch(proof)
            row = self.store.update(import_id, state="fetched", proof=json.dumps(proof))
            verification = self._verify(blob, envelope, proof)
            self.store.save_material(import_id, blob, envelope)
            row = self.store.update(import_id, state="verified", verification=json.dumps(verification))
            log.info("reception verifiee import=%s publication=%s version=%s", import_id[:8], proof["publication_id"][:18],
                     proof["version"])
            return row
        except Rejected as exc:
            self.store.discard_material(import_id)
            fields = {"state": "rejected", "rejection": json.dumps({"code": exc.code, "message": exc.message})}
            if exc.code == "HASH_MISMATCH" and getattr(exc, "verification", None):
                fields["verification"] = json.dumps(exc.verification)
            log.info("reception refusee import=%s code=%s", import_id[:8], exc.code)
            return self.store.update(import_id, **fields)

    def _fetch(self, proof: dict) -> tuple[bytes, dict]:
        producer = proof["author_org_id"]
        try:
            entry = self.directory.entry(producer)
        except RecipientRejected:
            raise Rejected("ORG_NOT_ACTIVE", "Producteur absent de l'annuaire ou inactif.") from None
        except DirectoryUnavailable:
            raise ProblemError("CHAIN_UNREACHABLE", "Annuaire indisponible : réception reportée.") from None
        endpoint = entry.get("exchange_endpoint") if isinstance(entry, dict) else None
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise ProblemError("PRODUCER_UNAVAILABLE", "Point d'échange du producteur inconnu.")
        base = f"/exchange/v1/publications/{proof['publication_id']}/versions/{proof['version']}"
        status, blob, _ = self.client.get(endpoint, producer, base + "/package", packets.MAX_PACKET_BYTES)
        if status != 200:
            raise _producer_problem(status, blob)
        status, raw, _ = self.client.get(endpoint, producer, base + "/key-envelope", MAX_ENVELOPE_BYTES)
        if status != 200:
            raise _producer_problem(status, raw)
        try:
            envelope = json.loads(raw)
        except ValueError:
            raise Rejected("FORMAT_INVALID", "Enveloppe illisible.") from None
        return blob, envelope

    def _verify(self, blob: bytes, envelope: object, proof: dict) -> dict:
        expected = proof["ciphertext_hash"]
        computed = packets.fingerprint(blob)  # avant tout déchiffrement
        verification = {"expected_sha256": expected, "computed_sha256": computed,
                        "match": hmac.compare_digest(expected, computed)}
        if not verification["match"]:
            exc = Rejected("HASH_MISMATCH", "Le paquet reçu ne correspond pas à l'empreinte du registre.")
            exc.verification = verification
            raise exc
        self._open(blob, envelope, proof)  # lève Rejected ; le clair est jeté
        return verification

    def _open(self, blob: bytes, envelope: object, proof: dict) -> dict:
        if not isinstance(envelope, dict) or envelope.get("org_id") != self.org_id:
            raise Rejected("DECRYPT_FAILED", "Enveloppe non adressée à notre organisation.")
        context = packets.PacketContext(proof["publication_id"], proof["version"], proof["author_org_id"])
        try:
            env = envelopes.Envelope.from_manifest_entry(envelope, publication_id=proof["publication_id"],
                                                         version=proof["version"])
            key = self.keyring().unwrap(env)
        except packets.PacketError as exc:
            if exc.code == "INTERNAL":
                raise ProblemError("INTERNAL", "Trousseau de déchiffrement local indisponible.") from None
            raise Rejected("DECRYPT_FAILED", "Enveloppe incompatible avec nos clés.") from None
        try:
            return packets.open_packet(blob, key, context, expected_sha256=proof["ciphertext_hash"])
        except packets.PacketError as exc:
            code = exc.code if exc.code in REJECTIONS else "FORMAT_INVALID"
            raise Rejected(code, "Paquet refusé : " + {"DECRYPT_FAILED": "déchiffrement impossible.",
                                                       "HASH_MISMATCH": "empreinte différente."}.get(code, "format invalide."))

    def get(self, import_id: str) -> dict:
        row = self.store.get(import_id) if import_id and UUID4.fullmatch(import_id) else None
        if row is None:
            raise ProblemError("NOT_FOUND")
        return row

    def preview(self, import_id: str) -> dict:
        row = self.get(import_id)
        if row["state"] not in ("verified", "imported"):
            raise ProblemError("CONFLICT", "Aucune prévisualisation : la réception n'est pas vérifiée.")
        # US-035: a previously received local copy remains readable after suspension.
        # US-042 applies fresh rights to comparison and new imports, not to this historical view.
        proof = json.loads(row["proof"])
        try:
            blob, envelope = self.store.load_material(import_id)
            verification = self._verify(blob, envelope, proof)  # revérifié à chaque affichage
            clear = self._open(blob, envelope, proof)
        except (Rejected, OSError, ValueError):
            log.warning("previsualisation refusee import=%s : copie locale absente ou alteree", import_id[:8])
            raise ProblemError("CONFLICT", "Copie locale absente ou altérée : relancez la réception.") from None
        return build_preview(row, proof, verification, clear, self._producer_name(proof["author_org_id"]))

    def _current(self, row: dict) -> dict:
        proof = self._proof(row["publication_id"], row["version"])
        if self.chain.status(self.org_id) != "active":
            raise ProblemError("ORG_NOT_ACTIVE", "Organisation suspendue : comparaison et import refusés.")
        if proof.get("status") != "active":
            raise ProblemError("PACKAGE_UNAVAILABLE", "Publication retirée : aucune nouvelle lecture ni import.")
        stored = json.loads(row["proof"])
        if any(proof.get(key) != stored.get(key) for key in ("author_org_id", "ciphertext_hash", "previous_version")):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve différente de la réception vérifiée.")
        return proof

    def comparison(self, import_id: str) -> dict:
        row = self.get(import_id)
        if row["state"] not in ("verified", "imported"):
            raise ProblemError("CONFLICT", "La correction doit être vérifiée avant comparaison.")
        previous = self.store.get(row["previous_import_id"]) if row.get("previous_import_id") else self.store.previous_import(row)

        def clear(item):
            proof = self._current(item)
            try:
                blob, envelope = self.store.load_material(item["import_id"])
                self._verify(blob, envelope, proof)
                return self._open(blob, envelope, proof)
            except (Rejected, OSError, ValueError):
                raise ProblemError("CONFLICT", "Copie de comparaison absente ou altérée : aucun import autorisé.") from None

        current = clear(row)
        changes = compare_snapshots(clear(previous), current) if previous else None
        return {"import_id": import_id, "version": row["version"],
                "previous": {k: previous[k] for k in ("import_id", "version", "misp_event_uuid")} if previous else None,
                "requires_acceptance": previous is not None and row["state"] != "imported",
                "scope": "producer_snapshots", "local_analysis_preserved": True, "changes": changes}

    def _producer_name(self, org_id: str) -> str | None:
        try:
            entry = self.directory.entry(org_id)
        except (RecipientRejected, DirectoryUnavailable):
            return None
        name = entry.get("display_name") if isinstance(entry, dict) else None
        return name if isinstance(name, str) else None


def build_preview(row: dict, proof: dict, verification: dict, clear: dict, producer_name: str | None) -> dict:
    content = clear.get("content") if isinstance(clear.get("content"), dict) else {}
    event = content.get("Event") if isinstance(content.get("Event"), dict) else {}
    tags = [t.get("name") for t in event.get("Tag") or [] if isinstance(t, dict) and isinstance(t.get("name"), str)]
    attributes = [{k: a[k] for k in ("type", "category", "value", "to_ids", "comment") if k in a}
                  for a in event.get("Attribute") or [] if isinstance(a, dict)]
    tx = proof.get("tx") if isinstance(proof.get("tx"), dict) else {}
    return {
        "import_id": row["import_id"],
        "provenance": {"producer_org_id": proof["author_org_id"], "producer_name": producer_name,
                       "publication_id": proof["publication_id"], "version": proof["version"],
                       "previous_version": proof.get("previous_version"), "tx_hash": tx.get("tx_hash"),
                       "confirmed_at": tx.get("confirmed_at") or proof.get("recorded_at")},
        "integrity": {**verification, "decrypted": True,
                      "note": "Intégrité et origine vérifiées. Cela ne confirme pas que la menace est réelle."},
        "restrictions": content.get("restrictions") if isinstance(content.get("restrictions"), dict) else {},
        "announced": {"threat_level_id": event.get("threat_level_id"), "analysis": event.get("analysis"),
                      "attack_techniques": content.get("attack_techniques") or [], "tags": tags},
        "content": {"info": event.get("info"), "date": event.get("date"), "attributes": attributes},
    }


def keyring_from_env(org_id: str) -> Callable[[], envelopes.KeyRing]:
    folder = os.environ.get("ENCRYPTION_PRIVATE_KEY_DIR", "").strip()

    def load() -> envelopes.KeyRing:
        if not folder:
            raise packets.PacketError("INTERNAL", "ENCRYPTION_PRIVATE_KEY_DIR non configuré")
        return envelopes.KeyRing.from_directory(org_id, Path(folder))
    return load
