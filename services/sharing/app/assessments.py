"""US-044: persistent assessment tasks, encrypted justification and receipt-gated success.

Only the assessor and original producer receive envelopes. CTI1 and RSA wrapping are
reused with an explicit assessment plaintext profile and a separate private packet store.
No justification text is persisted in SQL or submitted to the chain.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3

from ztc_auth import ProblemError
from app import envelopes, packets, schemas
from app.directory import DirectoryUnavailable, RecipientRejected
from app.drafts import UUID4
from app.publications import LedgerRejected, LedgerUnavailable
from app.storage import PacketStore, StorageError, StoreLock

PROFILE = "assessment-plaintext.schema.json"
VERDICTS = {"corroborated", "plausible", "doubtful", "false_positive"}
BASE = "/api/v1/sharing/assessments"
EXCHANGE = "/exchange/v1/assessments/{publication_id}/versions/{version}"
TERMINAL = {"confirmed", "reverted", "failed"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
  operation_id TEXT PRIMARY KEY, publication_id TEXT NOT NULL, version INTEGER NOT NULL,
  assessor_org_id TEXT NOT NULL, author_org_id TEXT NOT NULL, source_hash TEXT NOT NULL,
  verdict TEXT NOT NULL, confidence INTEGER NOT NULL, requested_by TEXT NOT NULL,
  request_hash TEXT NOT NULL, state TEXT NOT NULL, justification_sha256 TEXT,
  tx_hash TEXT, block_number INTEGER, confirmed_at TEXT, failure TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_live_assessment ON assessments(publication_id, version)
  WHERE state IN ('preparing','pending','submitted','confirmed');
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(body):
    fields = {"publication_id", "version", "verdict", "confidence", "justification"}
    if not isinstance(body, dict) or set(body) != fields:
        raise ProblemError("VALIDATION_FAILED", "Référence, verdict, confiance et justification obligatoires.")
    if (not isinstance(body["publication_id"], str) or not packets.BYTES32.fullmatch(body["publication_id"])
            or type(body["version"]) is not int or not 1 <= body["version"] <= 65535
            or not isinstance(body["verdict"], str) or body["verdict"] not in VERDICTS
            or type(body["confidence"]) is not int or not 0 <= body["confidence"] <= 100
            or not isinstance(body["justification"], str)):
        raise ProblemError("VALIDATION_FAILED", "Évaluation invalide.")
    text = body["justification"].strip()
    if not 10 <= len(text) <= 4000 or any(ord(c) < 32 and c not in "\n\r\t" for c in text):
        raise ProblemError("VALIDATION_FAILED", "Justification attendue : 10 à 4 000 caractères non vides.")
    return {**body, "justification": text}


class AssessmentStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.root / "assessments.sqlite3"
        lock = self.root / "assessments.lock"
        with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY, 0o600), "ab") as handle:
            if lock.stat().st_size == 0:
                handle.write(b"0")
        self.lock = StoreLock(lock)
        with closing(self.db()) as db:
            db.executescript(SCHEMA)
        self.path.chmod(0o600)

    def db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def get(self, operation):
        with closing(self.db()) as db:
            row = db.execute("SELECT * FROM assessments WHERE operation_id=?", (operation,)).fetchone()
        return dict(row) if row else None

    def active(self, pub, version):
        with closing(self.db()) as db:
            row = db.execute("SELECT * FROM assessments WHERE publication_id=? AND version=? "
                             "AND state IN ('preparing','pending','submitted','confirmed')", (pub, version)).fetchone()
        return dict(row) if row else None

    def latest(self, pub, version):
        with closing(self.db()) as db:
            row = db.execute("SELECT * FROM assessments WHERE publication_id=? AND version=? "
                             "ORDER BY rowid DESC LIMIT 1", (pub, version)).fetchone()
        return dict(row) if row else None

    def insert(self, fields):
        with closing(self.db()) as db:
            try:
                db.execute(f"INSERT INTO assessments ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                           tuple(fields.values()))
            except sqlite3.IntegrityError:
                raise ProblemError("CONFLICT", "Une évaluation de cette version existe déjà pour votre organisation.") from None
        return self.get(fields["operation_id"])

    def update(self, operation, **fields):
        fields["updated_at"] = now()
        with closing(self.db()) as db:
            db.execute(f"UPDATE assessments SET {','.join(k + '=?' for k in fields)} WHERE operation_id=?",
                       (*fields.values(), operation))
        return self.get(operation)


def public(row):
    fields = ("operation_id", "publication_id", "version", "assessor_org_id", "verdict", "confidence",
              "justification_sha256", "state", "created_at", "updated_at", "failure")
    result = {k: row[k] for k in fields if row.get(k) is not None}
    if row.get("tx_hash"):
        result["tx"] = {"tx_hash": row["tx_hash"]}
        if row.get("block_number") is not None:
            result["tx"].update(block_number=row["block_number"], confirmed_at=row["confirmed_at"])
    return result


class Assessments:
    def __init__(self, data_dir, *, org_id, chain, directory, receiver, ledger):
        self.org_id, self.chain, self.directory = org_id, chain, directory
        self.receiver, self.ledger = receiver, ledger
        self.store = AssessmentStore(Path(data_dir) / "assessments")
        self.material = PacketStore(Path(data_dir) / "assessment-material")
        self.material.recover()

    def _rights(self, pub, version):
        proof = self.receiver._proof(pub, version)
        if self.chain.status(self.org_id) != "active":
            raise ProblemError("ORG_NOT_ACTIVE")
        if proof.get("status") != "active":
            raise ProblemError("PACKAGE_UNAVAILABLE")
        if schemas.errors("publication.schema.json", proof):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve de publication incohérente.")
        return proof

    def _received(self, pub, version):
        proof = self._rights(pub, version)
        known = self.receiver.store.recent(pub, version)
        verified = next((r for r in known if r["state"] in ("verified", "imported")), None)
        if verified is None:
            raise ProblemError("ACCESS_DENIED", "Vérifiez la réception de cette version avant de l'évaluer.")
        # Reuses the existing current-proof and local crypto verification, with no new import.
        row = self.receiver.get(verified["import_id"])
        self.receiver._current(row)
        self.receiver.preview(row["import_id"])
        return proof

    def request(self, operation, body, user):
        if not operation or not UUID4.fullmatch(operation):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key attendu (UUID v4).")
        request = parse(body)
        digest = hashlib.sha256(packets.canonical_json(request)).hexdigest()
        with self.store.lock:
            row = self.store.get(operation)
            if row and (row["request_hash"] != digest or row["requested_by"] != user):
                raise ProblemError("IDEMPOTENCY_CONFLICT")
            started = row is None
            if row is None:
                proof = self._received(request["publication_id"], request["version"])
                stamp = now()
                row = self.store.insert({k: request[k] for k in ("publication_id", "version", "verdict", "confidence")} |
                    dict(operation_id=operation, assessor_org_id=self.org_id, author_org_id=proof["author_org_id"],
                         source_hash=proof["ciphertext_hash"], requested_by=user, request_hash=digest,
                         state="preparing", created_at=stamp, updated_at=stamp))
            if row["state"] == "preparing":
                try:
                    proof = self._received(row["publication_id"], row["version"])
                    self._same_source(row, proof)
                    self._prepare(row, request)
                    stored = self.material.get(row["publication_id"], row["version"])
                    row = self.store.update(operation, justification_sha256=stored.sha256, state="pending", failure=None)
                except (StorageError, packets.PacketError, OSError, DirectoryUnavailable, RecipientRejected):
                    # No transaction can exist before the durable pending state.
                    self._discard(row)
                    row = self.store.update(operation, state="failed", failure="PREPARATION_FAILED")
            return public(self._drive(row)), started

    def _discard(self, row):
        try:
            self.material.delete(row["publication_id"], row["version"])
        except StorageError as error:
            if error.code != "NOT_FOUND":
                raise

    def _prepare(self, row, request):
        pub, version = row["publication_id"], row["version"]
        ctx = packets.PacketContext(pub, version, self.org_id)
        clear = dict(schema="cti-share/assessment-plaintext/v1", publication_id=pub, version=version,
                     producer_org_id=self.org_id, content=dict(author_org_id=row["author_org_id"],
                         verdict=row["verdict"], confidence=row["confidence"], justification=request["justification"]))
        try:
            existing = self.material.get(pub, version)
        except StorageError as error:
            if error.code != "NOT_FOUND":
                raise
        else:
            # A crash after atomic file publication may leave preparing SQL state.
            entry = envelopes.load_envelope(self.material, pub, version, self.org_id)
            key = self.receiver.keyring().unwrap(entry)
            actual = packets.open_packet(existing.blob, key, ctx, existing.sha256, profile=PROFILE)
            if actual != clear:
                raise packets.PacketError("HASH_MISMATCH", "Préparation incohérente.")
            return
        producer = self.directory.verify(self.org_id)
        author = self.directory.verify(row["author_org_id"])
        sealed = packets.prepare(clear, ctx, profile=PROFILE)
        wrapped = envelopes.wrap_for_draft(sealed.key, ctx, draft_recipients=[row["author_org_id"]],
                    recipient_keys={row["author_org_id"]: author}, producer_key=producer)
        envelopes.store_sealed(self.material, sealed, wrapped)

    @staticmethod
    def _same_source(row, proof):
        if (row["author_org_id"], row["source_hash"]) != (proof["author_org_id"], proof["ciphertext_hash"]):
            raise ProblemError("CHAIN_UNREACHABLE", "La preuve a changé depuis la réception.")

    def _drive(self, row):
        if row["state"] in TERMINAL or row["state"] == "preparing":
            return row
        operation = row["operation_id"]
        try:
            task = self.ledger().get(operation)
            if task is None:
                self._same_source(row, self._rights(row["publication_id"], row["version"]))
                stored = self.material.get(row["publication_id"], row["version"])
                if not hmac.compare_digest(stored.sha256, row["justification_sha256"]):
                    raise ProblemError("HASH_MISMATCH")
                body = {k: row[k] for k in ("publication_id", "version", "verdict", "confidence", "justification_sha256")}
                task = self.ledger().submit(operation, dict(action="assess", **body))
            if not isinstance(task, dict) or task.get("operation_id") != operation:
                raise LedgerUnavailable()
            state = task.get("state")
            if state == "confirmed":
                tx = {k: task[k] for k in ("tx_hash", "block_number", "confirmed_at") if k in task}
                assessment = {k: row[k] for k in ("publication_id", "version", "assessor_org_id", "verdict", "confidence",
                                                 "justification_sha256", "created_at")}
                if (len(tx) != 3 or schemas.errors("assessment.schema.json", dict(assessment, tx=tx))):
                    raise LedgerUnavailable()
                try:
                    stamp = datetime.fromisoformat(tx["confirmed_at"].replace("Z", "+00:00"))
                    if stamp.tzinfo is None:
                        raise ValueError()
                except (ValueError, AttributeError):
                    raise LedgerUnavailable() from None
                stored = self.material.get(row["publication_id"], row["version"])
                if not hmac.compare_digest(stored.sha256, row["justification_sha256"]):
                    raise ProblemError("HASH_MISMATCH")
                self.material.confirm(row["publication_id"], row["version"])
                return self.store.update(operation, state="confirmed", failure=None, **tx)
            if state in ("reverted", "failed"):
                self._discard(row)
                return self.store.update(operation, state=state, failure="TRANSACTION_REJECTED")
            if state not in ("pending", "submitted"):
                raise LedgerUnavailable()
            tx_hash = task.get("tx_hash")
            if tx_hash is not None and not packets.BYTES32.fullmatch(str(tx_hash)):
                raise LedgerUnavailable()
            return self.store.update(operation, state=state, tx_hash=tx_hash, failure=None)
        except LedgerRejected:
            self._discard(row)
            return self.store.update(operation, state="failed", failure="TRANSACTION_REJECTED")
        except (LedgerUnavailable, ProblemError, StorageError, OSError):
            # Unknown outcome: keep the exact packet and operation; NEVER create another transaction key.
            return self.store.update(operation, failure="RESULT_PENDING")

    def get(self, operation):
        if not UUID4.fullmatch(operation or ""):
            raise ProblemError("NOT_FOUND")
        with self.store.lock:
            row = self.store.get(operation)
            if row is None:
                raise ProblemError("NOT_FOUND")
            return public(self._drive(row))

    def for_version(self, pub, version):
        if (not packets.BYTES32.fullmatch(pub or "") or not str(version).isdigit()
                or not 1 <= int(version) <= 65535):
            raise ProblemError("VALIDATION_FAILED", "Référence de version invalide.")
        row = self.store.latest(pub, int(version))
        if row is None:
            raise ProblemError("NOT_FOUND")
        return self.get(row["operation_id"])

    def _confirmed(self, pub, version, caller):
        if not packets.BYTES32.fullmatch(pub or "") or not str(version).isdigit() or not 1 <= int(version) <= 65535:
            raise ProblemError("NOT_FOUND")
        row = self.store.active(pub, int(version))
        if row is None or row["state"] != "confirmed" or caller not in (self.org_id, row["author_org_id"]):
            raise ProblemError("NOT_FOUND")
        proof = self._rights(pub, int(version))
        self._same_source(row, proof)
        history = self.chain.history(pub)
        found = [a for a in history.get("assessments", []) if isinstance(a, dict)
                 and a.get("version") == int(version) and a.get("assessor_org_id") == self.org_id]
        if (len(found) != 1 or schemas.errors("assessment.schema.json", found[0])
                or any(found[0].get(k) != row[k] for k in ("publication_id", "verdict", "confidence", "justification_sha256"))):
            raise ProblemError("CHAIN_UNREACHABLE", "Évaluation confirmée non vérifiable dans le registre.")
        try:
            stored = self.material.get(pub, int(version))
            if stored.state != "confirmed" or not hmac.compare_digest(stored.sha256, row["justification_sha256"]):
                raise ProblemError("HASH_MISMATCH")
        except StorageError:
            raise ProblemError("PACKAGE_UNAVAILABLE", "Justification protégée indisponible.") from None
        return row, stored

    def package(self, pub, version, caller):
        _, stored = self._confirmed(pub, version, caller)
        return stored

    def envelope(self, pub, version, caller):
        self._confirmed(pub, version, caller)
        try:
            return envelopes.load_envelope(self.material, pub, int(version), caller).manifest_entry()
        except (StorageError, packets.PacketError):
            raise ProblemError("PACKAGE_UNAVAILABLE") from None

    def justification(self, operation):
        row = self.store.get(operation) if UUID4.fullmatch(operation or "") else None
        if row is None or row["state"] != "confirmed":
            raise ProblemError("NOT_FOUND")
        row, stored = self._confirmed(row["publication_id"], row["version"], self.org_id)
        try:
            envelope = envelopes.load_envelope(self.material, row["publication_id"], row["version"], self.org_id)
            key = self.receiver.keyring().unwrap(envelope)
            clear = packets.open_packet(stored.blob, key,
                packets.PacketContext(row["publication_id"], row["version"], self.org_id),
                expected_sha256=row["justification_sha256"], profile=PROFILE)
            if any(clear["content"][k] != row[k] for k in ("verdict", "confidence", "author_org_id")):
                raise packets.PacketError("HASH_MISMATCH", "Contexte incohérent.")
        except (packets.PacketError, OSError):
            raise ProblemError("HASH_MISMATCH", "Justification absente ou altérée.") from None
        return dict(assessment=public(row), **clear["content"])
