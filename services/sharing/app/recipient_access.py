"""US-040: durable recipient changes; encrypted envelopes precede on-chain activation.

The immutable packet and original envelopes remain in PacketStore. Additional envelopes
are stored with the operation, before submission, and served only after its receipt and
the exchange API's current-rights check. No plaintext content key is persisted.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from ztc_auth import ProblemError

from app import envelopes, packets
from app.directory import DirectoryUnavailable, RecipientRejected
from app.publications import LedgerRejected, LedgerUnavailable
from app.storage import StorageError

ID = re.compile(r"^0x[0-9a-f]{64}$")
OPEN = ("pending", "submitted")
SCHEMA = """
CREATE TABLE IF NOT EXISTS recipient_changes (
    operation_id TEXT PRIMARY KEY,
    publication_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    recipients TEXT NOT NULL,
    envelopes TEXT NOT NULL,
    state TEXT NOT NULL,
    tx_hash TEXT,
    block_number INTEGER,
    confirmed_at TEXT,
    failure TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS recipient_change_open
    ON recipient_changes(publication_id, version) WHERE state IN ('pending', 'submitted');
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reference(publication_id: str, version: str) -> tuple[str, int]:
    if not ID.fullmatch(publication_id or ""):
        raise ProblemError("VALIDATION_FAILED", "Identifiant de publication invalide.")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", version or "") or int(version) > 65535:
        raise ProblemError("VALIDATION_FAILED", "Version attendue : 1 à 65535.")
    return publication_id, int(version)


def parse_recipients(body: object, org_id: str) -> list[str]:
    if not isinstance(body, dict) or set(body) != {"recipients"}:
        raise ProblemError("VALIDATION_FAILED", "Seul le champ recipients est attendu.")
    recipients = body["recipients"]
    if (not isinstance(recipients, list) or not 1 <= len(recipients) <= 32
            or any(not isinstance(r, str) or not ID.fullmatch(r) or r == org_id for r in recipients)
            or len(set(recipients)) != len(recipients)):
        raise ProblemError("VALIDATION_FAILED", "1 à 32 destinataires distincts attendus, hors producteur.",
                           errors=[{"pointer": "/recipients", "message": "Liste de destinataires invalide."}])
    return sorted(recipients)


def public(row: dict) -> dict:
    result = {k: row[k] for k in ("operation_id", "publication_id", "version", "state", "created_at", "updated_at")}
    result["recipients"] = json.loads(row["recipients"])
    if row.get("tx_hash"):
        result["tx"] = {"tx_hash": row["tx_hash"]}
        if row.get("block_number") is not None:
            result["tx"].update(block_number=row["block_number"], confirmed_at=row["confirmed_at"])
    if row.get("failure"):
        result["failure"] = row["failure"]
    return result


class AccessStore:
    def __init__(self, data_dir: Path):
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self.path = Path(data_dir) / "recipient-access.sqlite3"
        with closing(self.db()) as db:
            db.executescript(SCHEMA)

    def db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def get(self, operation_id: str) -> dict | None:
        with closing(self.db()) as db:
            row = db.execute("SELECT * FROM recipient_changes WHERE operation_id = ?", (operation_id,)).fetchone()
        return dict(row) if row else None

    def latest(self, pub: str, version: int) -> dict | None:
        with closing(self.db()) as db:
            row = db.execute("SELECT * FROM recipient_changes WHERE publication_id = ? AND version = ? "
                             "ORDER BY rowid DESC LIMIT 1", (pub, version)).fetchone()
        return dict(row) if row else None

    def claim(self, row: dict) -> tuple[dict, bool]:
        with closing(self.db()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute("SELECT * FROM recipient_changes WHERE operation_id = ?",
                                      (row["operation_id"],)).fetchone()
                if existing:
                    if existing["request_hash"] != row["request_hash"]:
                        raise ProblemError("IDEMPOTENCY_CONFLICT", "Même clé pour d'autres destinataires.")
                    db.execute("COMMIT")
                    return dict(existing), False
                columns = ", ".join(row)
                db.execute(f"INSERT INTO recipient_changes ({columns}) VALUES ({', '.join('?' * len(row))})",
                           tuple(row.values()))
                db.execute("COMMIT")
                return row, True
            except sqlite3.IntegrityError:
                db.execute("ROLLBACK")
                raise ProblemError("CONFLICT", "Une modification des destinataires est déjà en cours.") from None
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def update(self, operation_id: str, **fields) -> dict:
        fields["updated_at"] = now()
        with closing(self.db()) as db:
            db.execute(f"UPDATE recipient_changes SET {', '.join(f'{k} = ?' for k in fields)} WHERE operation_id = ?",
                       (*fields.values(), operation_id))
        return self.get(operation_id)

    def envelope(self, pub: str, version: int, org: str) -> dict | None:
        with closing(self.db()) as db:
            rows = db.execute("SELECT envelopes FROM recipient_changes WHERE publication_id = ? AND version = ? "
                              "AND state = 'confirmed' ORDER BY rowid DESC", (pub, version))
            for row in rows:
                entry = json.loads(row["envelopes"]).get(org)
                if entry is not None:
                    return entry
        return None


class RecipientAccess:
    def __init__(self, *, store, packets_store, chain, directory, ledger, keyring, org_id: str):
        self.store, self.packets = store, packets_store
        self.chain, self.directory, self._ledger, self.keyring = chain, directory, ledger, keyring
        self.org_id = org_id
        self.lock = threading.RLock()

    @property
    def ledger(self):
        return self._ledger()

    def proof(self, pub: str, version: int) -> dict:
        proof = self.chain.proof(pub, version)
        if (not isinstance(proof, dict) or proof.get("publication_id") != pub or proof.get("version") != version
                or not ID.fullmatch(str(proof.get("ciphertext_hash", "")))
                or not isinstance(proof.get("recipients"), list)
                or any(not isinstance(r, str) or not ID.fullmatch(r) for r in proof["recipients"])
                or proof.get("status") not in ("active", "withdrawn")):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve illisible : destinataires inchangés.")
        if proof.get("author_org_id") != self.org_id:
            raise ProblemError("ACCESS_DENIED", "Seule l'organisation productrice peut gérer les destinataires.")
        return proof

    def prepare(self, pub: str, version: int, recipients: list[str], proof: dict) -> dict:
        added = sorted(set(recipients) - set(proof["recipients"]))
        if not added:
            return {}  # un retrait n'exige ni déchiffrement ni nouvelle enveloppe
        try:
            stored = self.packets.get(pub, version)
            if stored.state != "confirmed" or stored.sha256 != proof["ciphertext_hash"]:
                raise StorageError("PACKAGE_UNAVAILABLE", "Paquet non confirmé ou empreinte différente.")
            producer = envelopes.load_envelope(self.packets, pub, version, self.org_id)
            key = self.keyring().unwrap(producer)
            context = packets.PacketContext(pub, version, self.org_id)
            packets.open_packet(stored.blob, key, context, expected_sha256=proof["ciphertext_hash"])
            wrapped = envelopes.wrap_for_draft(
                key, context, draft_recipients=added,
                recipient_keys={org: self.directory.verify(org) for org in added},
                producer_key=self.directory.verify(self.org_id))
            return {env.org_id: env.manifest_entry() for env in wrapped if env.org_id != self.org_id}
        except (StorageError, packets.PacketError):
            raise ProblemError("PACKAGE_UNAVAILABLE", "Enveloppe impossible à préparer : aucun droit envoyé.") from None
        except RecipientRejected:
            raise ProblemError("VALIDATION_FAILED", "Destinataire sans clé vérifiée : aucun droit envoyé.") from None
        except DirectoryUnavailable:
            raise ProblemError("CHAIN_UNREACHABLE", "Annuaire indisponible : aucun droit envoyé.") from None

    def request(self, pub: str, version: int, recipients: list[str], operation_id: str) -> tuple[dict, bool]:
        digest = hashlib.sha256(json.dumps([pub, version, recipients]).encode()).hexdigest()
        with self.lock:
            existing = self.store.get(operation_id)
            if existing:
                if existing["request_hash"] != digest:
                    raise ProblemError("IDEMPOTENCY_CONFLICT", "Même clé pour d'autres destinataires.")
                return public(self.refresh(existing)), False
            proof = self.proof(pub, version)
            if proof["status"] != "active":
                raise ProblemError("CONFLICT", "Publication retirée : destinataires inchangés.")
            if set(recipients) == set(proof["recipients"]):
                raise ProblemError("CONFLICT", "Ces destinataires sont déjà autorisés.")
            prepared = self.prepare(pub, version, recipients, proof)
            row = {"operation_id": operation_id, "publication_id": pub, "version": version,
                   "request_hash": digest, "recipients": json.dumps(recipients), "envelopes": json.dumps(prepared),
                   "state": "pending", "created_at": now(), "updated_at": now()}
            try:
                row, started = self.store.claim(row)  # durable avant le premier envoi
            except sqlite3.OperationalError:
                raise ProblemError("INTERNAL", "Stockage indisponible : aucun droit envoyé.") from None
            return public(self.submit(row) if started else self.refresh(row)), started

    def submit(self, row: dict) -> dict:
        body = {"action": "update_recipients", "publication_id": row["publication_id"], "version": row["version"],
                "recipients": json.loads(row["recipients"])}
        try:
            task = self.ledger.submit(row["operation_id"], body)
        except LedgerRejected:
            return self.store.update(row["operation_id"], state="failed",
                                     failure="Modification refusée : les droits précédents restent applicables.")
        except LedgerUnavailable:
            return row  # issue inconnue : réutiliser la même opération
        return self.apply(row, task)

    def apply(self, row: dict, task: dict) -> dict:
        if not isinstance(task, dict) or task.get("operation_id") != row["operation_id"]:
            return row
        state, tx = task.get("state"), task.get("tx_hash")
        if state == "confirmed":
            block, timestamp = task.get("block_number"), task.get("confirmed_at")
            try:
                valid_time = isinstance(timestamp, str) and timestamp.endswith("Z") and datetime.fromisoformat(timestamp)
            except ValueError:
                valid_time = False
            if not (ID.fullmatch(str(tx)) and type(block) is int and block >= 0 and valid_time):
                return row  # un état seul ne constitue pas un reçu confirmé
            return self.store.update(row["operation_id"], state=state, tx_hash=tx,
                                     block_number=block, confirmed_at=timestamp)
        if state == "failed" and ID.fullmatch(str(tx)) and task.get("block_number") is None:
            # Le ledger garde le hash signé lors d'un envoi incertain. Un reçu peut encore arriver.
            return self.store.update(row["operation_id"], state="submitted", tx_hash=tx)
        if state in ("reverted", "failed"):
            return self.store.update(row["operation_id"], state=state,
                                     failure="Transaction échouée : les droits précédents restent applicables.")
        if state in OPEN and ID.fullmatch(str(tx)):
            return self.store.update(row["operation_id"], state="submitted", tx_hash=tx)
        return row

    def refresh(self, row: dict) -> dict:
        if row["state"] not in OPEN:
            return row
        try:
            task = self.ledger.get(row["operation_id"])
        except (LedgerUnavailable, LedgerRejected):
            return row
        if task is None:
            return self.submit(row) if row["state"] == "pending" else row
        return self.apply(row, task)

    def current(self, pub: str, version: int) -> dict:
        with self.lock:
            proof = self.proof(pub, version)
            row = self.store.latest(pub, version)
            if row:
                row = self.refresh(row)
                proof = self.proof(pub, version)
            result = {"publication_id": pub, "version": version, "status": proof["status"],
                      "recipients": proof["recipients"]}
            if row:
                result["operation"] = public(row)
            return result

    def envelope(self, pub: str, version: int, org: str) -> envelopes.Envelope | None:
        with self.lock:
            latest = self.store.latest(pub, version)
            if latest:
                self.refresh(latest)
            entry = self.store.envelope(pub, version, org)
            return envelopes.Envelope.from_manifest_entry(entry, publication_id=pub, version=version) if entry else None
