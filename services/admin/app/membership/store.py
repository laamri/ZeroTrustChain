"""Persistance SQLite des demandes d'adhésion, des admissions et des compteurs de limitation.

Schéma versionné par PRAGMA user_version :
- v1 (US-014) : demandes pending / approved / rejected ;
- v2 (US-015) : statut approving, preuve de contrôle du compte, décisions, admissions, journal d'audit.
La migration v1 → v2 reconstruit la table des demandes en conservant toutes les lignes et les jetons de suivi.

Les doublons actifs sont refusés par des index uniques partiels : une demande en attente ou en cours
d'approbation bloque le même compte, la même raison sociale et le même contact ; un compte approuvé
ne peut plus être demandé. Seule l'empreinte SHA-256 du jeton de suivi est enregistrée.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3

from ztc_auth import ProblemError

SCHEMA_VERSION = 2
SUMMARY = ("request_id", "status", "legal_name", "display_name", "submitted_at")
REQUEST_COLUMNS = (
    "request_id", "status", "legal_name", "legal_name_key", "contact_email", "contact_email_key", "display_name",
    "exchange_endpoint", "encryption_key", "request_signing_key", "publisher_account", "publisher_account_key",
    "submitted_at", "updated_at", "tracking_token_sha256", "tracking_expires_at", "tracking_revoked_at")

REQUESTS_V2 = """
    CREATE TABLE membership_requests (
        request_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approving', 'approved', 'rejected')),
        legal_name TEXT NOT NULL, legal_name_key TEXT NOT NULL,
        contact_email TEXT NOT NULL, contact_email_key TEXT NOT NULL,
        display_name TEXT NOT NULL, exchange_endpoint TEXT NOT NULL,
        encryption_key TEXT NOT NULL, request_signing_key TEXT NOT NULL,
        publisher_account TEXT NOT NULL, publisher_account_key TEXT NOT NULL,
        submitted_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        tracking_token_sha256 TEXT NOT NULL UNIQUE CHECK (length(tracking_token_sha256) = 64),
        tracking_expires_at TEXT NOT NULL,
        tracking_revoked_at TEXT,
        account_proof_verified_at TEXT,
        decision TEXT CHECK (decision IN ('approve', 'reject')),
        decision_reason TEXT, documents_verified INTEGER, decided_at TEXT)"""
REQUEST_INDEXES = (
    "CREATE UNIQUE INDEX active_account ON membership_requests(publisher_account_key) "
    "WHERE status IN ('pending', 'approving', 'approved')",
    "CREATE UNIQUE INDEX active_legal_name ON membership_requests(legal_name_key) "
    "WHERE status IN ('pending', 'approving')",
    "CREATE UNIQUE INDEX active_contact ON membership_requests(contact_email_key) "
    "WHERE status IN ('pending', 'approving')",
    "CREATE INDEX requests_by_status ON membership_requests(status, submitted_at)",
)
OTHER_TABLES = (
    "CREATE TABLE IF NOT EXISTS membership_hits (bucket TEXT NOT NULL, client TEXT NOT NULL, at REAL NOT NULL)",
    "CREATE INDEX IF NOT EXISTS hits_by_client ON membership_hits(bucket, client, at)",
    """CREATE TABLE IF NOT EXISTS membership_challenges (
        nonce_sha256 TEXT PRIMARY KEY CHECK (length(nonce_sha256) = 64),
        request_id TEXT NOT NULL REFERENCES membership_requests(request_id),
        message TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS membership_admissions (
        request_id TEXT PRIMARY KEY REFERENCES membership_requests(request_id),
        org_id TEXT NOT NULL UNIQUE, org_slug TEXT NOT NULL UNIQUE,
        operation_id TEXT NOT NULL UNIQUE, tx_state TEXT NOT NULL, tx_hash TEXT, block_number INTEGER,
        attempts INTEGER NOT NULL, last_error TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL, approved_at TEXT, projection TEXT)""",
    """CREATE TABLE IF NOT EXISTS membership_idempotency (
        idempotency_key TEXT PRIMARY KEY, request_id TEXT NOT NULL, body_sha256 TEXT NOT NULL,
        operation_id TEXT, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS membership_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, at TEXT NOT NULL,
        action TEXT NOT NULL, actor TEXT, detail TEXT)""",
    "CREATE INDEX IF NOT EXISTS audit_by_request ON membership_audit(request_id, id)",
)


class MembershipStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
        self.migrate()
        if os.name == "posix":
            path.chmod(0o600)

    def migrate(self):
        with self.connection(transaction=True) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError("base des demandes d'adhésion plus récente que ce service")
            if version < SCHEMA_VERSION:
                exists = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                                    "AND name = 'membership_requests'").fetchone()
                if exists:
                    # v1 : la contrainte CHECK et les index partiels changent ; SQLite impose de reconstruire la table.
                    for index in ("pending_account", "pending_legal_name", "pending_contact", "requests_by_status"):
                        db.execute(f"DROP INDEX IF EXISTS {index}")
                    db.execute("ALTER TABLE membership_requests RENAME TO membership_requests_v1")
                db.execute(REQUESTS_V2)
                if exists:
                    columns = ", ".join(REQUEST_COLUMNS)
                    db.execute(f"INSERT INTO membership_requests({columns}) SELECT {columns} FROM membership_requests_v1")
                    db.execute("DROP TABLE membership_requests_v1")
                for statement in REQUEST_INDEXES:
                    db.execute(statement)
            for statement in OTHER_TABLES:
                db.execute(statement)
            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    @contextmanager
    def connection(self, *, transaction=False):
        db = None
        try:
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            if transaction:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if transaction:
                db.execute("COMMIT")
        except Exception:
            if db is not None and db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            if db is not None:
                db.close()

    def hit(self, bucket, client, *, limit, window_seconds, now):
        """Compte une tentative ; refuse au-delà de `limit` dans la fenêtre glissante, sans l'enregistrer."""
        with self.connection(transaction=True) as db:
            db.execute("DELETE FROM membership_hits WHERE bucket = ? AND at <= ?", (bucket, now - window_seconds))
            count = db.execute("SELECT COUNT(*) FROM membership_hits WHERE bucket = ? AND client = ?",
                               (bucket, client)).fetchone()[0]
            if count >= limit:
                oldest = db.execute("SELECT MIN(at) FROM membership_hits WHERE bucket = ? AND client = ?",
                                    (bucket, client)).fetchone()[0]
                retry = max(1, int(oldest + window_seconds - now) + 1)
                raise ProblemError("RATE_LIMITED", "Trop de demandes : réessayer plus tard.",
                                   headers={"Retry-After": str(retry)})
            db.execute("INSERT INTO membership_hits(bucket, client, at) VALUES (?, ?, ?)", (bucket, client, now))

    @staticmethod
    def audit(db, request_id, at, action, actor=None, detail=None):
        db.execute("INSERT INTO membership_audit(request_id, at, action, actor, detail) VALUES (?, ?, ?, ?, ?)",
                   (request_id, at, action, actor, detail[:200] if detail else None))

    def create(self, record):
        columns = ", ".join(record)
        marks = ", ".join("?" for _ in record)
        values = [json.dumps(v, sort_keys=True) if isinstance(v, dict) else v for v in record.values()]
        try:
            with self.connection(transaction=True) as db:
                db.execute(f"INSERT INTO membership_requests({columns}) VALUES ({marks})", values)
                self.audit(db, record["request_id"], record["submitted_at"], "submitted")
        except sqlite3.IntegrityError as error:
            message = str(error)
            if "publisher_account_key" in message:
                field = "/publisher_account"
            elif "legal_name_key" in message:
                field = "/legal_name"
            elif "contact_email_key" in message:
                field = "/contact_email"
            else:
                raise
            raise ProblemError("CONFLICT", "Une demande active existe déjà pour cette entreprise.",
                               errors=[{"pointer": field, "message": "Déjà utilisé par une demande active."}]) from None

    def tracking(self, request_id):
        with self.connection() as db:
            row = db.execute("SELECT request_id, status, submitted_at, updated_at, tracking_token_sha256, "
                             "tracking_expires_at, tracking_revoked_at, account_proof_verified_at "
                             "FROM membership_requests WHERE request_id = ?", (request_id,)).fetchone()
        return dict(row) if row else None

    def revoke_tracking(self, request_id, at):
        with self.connection(transaction=True) as db:
            db.execute("UPDATE membership_requests SET tracking_revoked_at = ? WHERE request_id = ?", (at, request_id))

    def list(self, status, limit):
        with self.connection() as db:
            rows = db.execute(f"SELECT {', '.join(SUMMARY)} FROM membership_requests WHERE status = ? "
                              "ORDER BY submitted_at, request_id LIMIT ?", (status, limit)).fetchall()
        return [dict(r) for r in rows]

    def get(self, request_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM membership_requests WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                return None
            admission = db.execute("SELECT * FROM membership_admissions WHERE request_id = ?",
                                   (request_id,)).fetchone()
            history = db.execute("SELECT at, action, actor, detail FROM membership_audit WHERE request_id = ? "
                                 "ORDER BY id DESC LIMIT 200", (request_id,)).fetchall()
        result = dict(row)
        for name in ("encryption_key", "request_signing_key"):
            result[name] = json.loads(result[name])
        result["admission"] = dict(admission) if admission else None
        result["history"] = [dict(h) for h in reversed(history)]
        return result

    # ------------------------------------------------------------------ preuve de contrôle du compte
    def add_challenge(self, request_id, nonce_sha256, message, expires_at):
        with self.connection(transaction=True) as db:
            db.execute("INSERT INTO membership_challenges(nonce_sha256, request_id, message, expires_at) "
                       "VALUES (?, ?, ?, ?)", (nonce_sha256, request_id, message, expires_at))

    def consume_challenge(self, request_id, nonce_sha256, now):
        """Consomme le défi (usage unique, même si la signature est ensuite refusée) ; None s'il n'est pas valable."""
        with self.connection(transaction=True) as db:
            row = db.execute("SELECT message, expires_at, used_at FROM membership_challenges "
                             "WHERE nonce_sha256 = ? AND request_id = ?", (nonce_sha256, request_id)).fetchone()
            if row is None or row["used_at"] is not None:
                return None
            db.execute("UPDATE membership_challenges SET used_at = ? WHERE nonce_sha256 = ?", (now, nonce_sha256))
            return row["message"] if row["expires_at"] > now else None

    def mark_proof_verified(self, request_id, at):
        with self.connection(transaction=True) as db:
            changed = db.execute("UPDATE membership_requests SET account_proof_verified_at = ?, updated_at = ? "
                                 "WHERE request_id = ? AND status = 'pending'", (at, at, request_id)).rowcount
            if changed:
                self.audit(db, request_id, at, "account_proof_verified")
        return bool(changed)

    # ------------------------------------------------------------------ décisions et admissions
    def idempotency(self, key):
        with self.connection() as db:
            row = db.execute("SELECT * FROM membership_idempotency WHERE idempotency_key = ?", (key,)).fetchone()
        return dict(row) if row else None

    def reject(self, request_id, key, body_sha256, reason, actor, at):
        with self.connection(transaction=True) as db:
            status = self._status(db, request_id)
            if status != "pending":
                raise ProblemError("CONFLICT", "Seule une demande en attente peut être refusée.")
            self._claim_key(db, key, request_id, body_sha256, None, at)
            db.execute("UPDATE membership_requests SET status = 'rejected', decision = 'reject', decision_reason = ?, "
                       "decided_at = ?, updated_at = ? WHERE request_id = ?", (reason, at, at, request_id))
            self.audit(db, request_id, at, "rejected", actor, reason)

    def start_approval(self, request_id, key, body_sha256, org_slug, reason, actor, at, new_org_id, operation_id):
        """pending → approving, atomiquement. L'org_id d'une tentative précédente est conservé."""
        with self.connection(transaction=True) as db:
            row = db.execute("SELECT status, account_proof_verified_at FROM membership_requests WHERE request_id = ?",
                             (request_id,)).fetchone()
            if row is None:
                raise ProblemError("NOT_FOUND")
            if row["status"] == "approving":
                raise ProblemError("CONFLICT", "Une approbation est déjà en cours pour cette demande.")
            if row["status"] != "pending":
                raise ProblemError("CONFLICT", "Seule une demande en attente peut être approuvée.")
            if row["account_proof_verified_at"] is None:
                raise ProblemError("CONFLICT", "Preuve de contrôle du compte de publication absente.",
                                   errors=[{"pointer": "/account_proof", "message": "Preuve requise avant approbation."}])
            self._claim_key(db, key, request_id, body_sha256, operation_id, at)
            previous = db.execute("SELECT org_id, attempts FROM membership_admissions WHERE request_id = ?",
                                  (request_id,)).fetchone()
            try:
                if previous:
                    db.execute("UPDATE membership_admissions SET org_slug = ?, operation_id = ?, tx_state = 'pending', "
                               "tx_hash = NULL, block_number = NULL, attempts = ?, last_error = NULL, updated_at = ? "
                               "WHERE request_id = ?", (org_slug, operation_id, previous["attempts"] + 1, at, request_id))
                else:
                    db.execute("INSERT INTO membership_admissions(request_id, org_id, org_slug, operation_id, tx_state, "
                               "attempts, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', 1, ?, ?)",
                               (request_id, new_org_id, org_slug, operation_id, at, at))
            except sqlite3.IntegrityError as error:
                if "org_slug" in str(error):
                    raise ProblemError("CONFLICT", "Identifiant court déjà attribué.",
                                       errors=[{"pointer": "/org_slug", "message": "Déjà utilisé."}]) from None
                raise
            db.execute("UPDATE membership_requests SET status = 'approving', decision = 'approve', decision_reason = ?, "
                       "documents_verified = 1, decided_at = ?, updated_at = ? WHERE request_id = ?",
                       (reason, at, at, request_id))
            org_id = previous["org_id"] if previous else new_org_id
            self.audit(db, request_id, at, "approval_started", actor, f"org_id={org_id} operation_id={operation_id}")
            return org_id

    @staticmethod
    def _claim_key(db, key, request_id, body_sha256, operation_id, at):
        if db.execute("SELECT 1 FROM membership_idempotency WHERE idempotency_key = ?", (key,)).fetchone():
            raise ProblemError("IDEMPOTENCY_CONFLICT", "Clé d'idempotence déjà utilisée par une autre décision.")
        db.execute("INSERT INTO membership_idempotency(idempotency_key, request_id, body_sha256, operation_id, "
                    "created_at) VALUES (?, ?, ?, ?, ?)", (key, request_id, body_sha256, operation_id, at))

    @staticmethod
    def _status(db, request_id):
        row = db.execute("SELECT status FROM membership_requests WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            raise ProblemError("NOT_FOUND")
        return row["status"]

    def profile(self, org_id):
        """Nom affiché et point d'échange d'une organisation admise (annuaire, US-021)."""
        with self.connection() as db:
            row = db.execute(
                "SELECT r.display_name, r.exchange_endpoint FROM membership_admissions a "
                "JOIN membership_requests r ON r.request_id = a.request_id "
                "WHERE a.org_id = ? AND r.status = 'approved'", (org_id,)).fetchone()
        return {"display_name": row[0], "exchange_endpoint": row[1]} if row else None

    def admission(self, request_id):
        with self.connection() as db:
            row = db.execute("SELECT a.*, r.status, r.publisher_account_key FROM membership_admissions a "
                             "JOIN membership_requests r USING (request_id) WHERE a.request_id = ?",
                             (request_id,)).fetchone()
        return dict(row) if row else None

    def record_task(self, request_id, operation_id, task, at, *, error=None, audit_action=None):
        """Met à jour l'état de la transaction, seulement pour l'opération courante d'une approbation en cours."""
        with self.connection(transaction=True) as db:
            current = db.execute(
                "SELECT a.tx_state, a.tx_hash FROM membership_admissions a JOIN membership_requests r "
                "USING (request_id) WHERE a.request_id = ? AND a.operation_id = ? AND r.status = 'approving'",
                (request_id, operation_id)).fetchone()
            if current is None:
                return
            state = task.get("state", "unknown")
            db.execute("UPDATE membership_admissions SET tx_state = ?, tx_hash = COALESCE(?, tx_hash), "
                       "block_number = COALESCE(?, block_number), last_error = ?, updated_at = ? "
                       "WHERE request_id = ?",
                       (state, task.get("tx_hash"), task.get("block_number"), error, at, request_id))
            # Une entrée d'audit par transaction envoyée (hash connu), pas à chaque relecture.
            if audit_action and task.get("tx_hash") and current["tx_hash"] != task.get("tx_hash"):
                self.audit(db, request_id, at, audit_action, detail=_tx_detail(task, error))

    def finish_approval(self, request_id, operation_id, task, projection, at):
        """approving → approved ; aussi pending → approved quand un envoi déclaré en échec a finalement abouti."""
        with self.connection(transaction=True) as db:
            changed = db.execute("UPDATE membership_requests SET status = 'approved', decision = 'approve', "
                                 "decision_reason = COALESCE(decision_reason, "
                                 "'Admission constatée dans OrganizationRegistry après reprise.'), "
                                 "documents_verified = COALESCE(documents_verified, 1), "
                                 "decided_at = COALESCE(decided_at, ?), updated_at = ? "
                                 "WHERE request_id = ? AND status IN ('approving', 'pending') AND request_id IN "
                                 "(SELECT request_id FROM membership_admissions WHERE operation_id = ?)",
                                 (at, at, request_id, operation_id)).rowcount
            if not changed:
                return False
            db.execute("UPDATE membership_admissions SET tx_state = ?, tx_hash = COALESCE(?, tx_hash), "
                       "block_number = COALESCE(?, block_number), last_error = NULL, approved_at = ?, projection = ?, "
                       "updated_at = ? WHERE request_id = ? AND operation_id = ?",
                       (task.get("state", "confirmed"), task.get("tx_hash"), task.get("block_number"), at,
                        json.dumps(projection, sort_keys=True), at, request_id, operation_id))
            self.audit(db, request_id, at, "approval_confirmed", detail=_tx_detail(task, None))
            return True

    def fail_approval(self, request_id, operation_id, task, error, at):
        """Échec définitif vérifié : retour à pending, org_id conservé pour une nouvelle tentative."""
        with self.connection(transaction=True) as db:
            changed = db.execute("UPDATE membership_requests SET status = 'pending', decision = NULL, "
                                 "decision_reason = NULL, documents_verified = NULL, decided_at = NULL, updated_at = ? "
                                 "WHERE request_id = ? AND status = 'approving' AND request_id IN "
                                 "(SELECT request_id FROM membership_admissions WHERE operation_id = ?)",
                                 (at, request_id, operation_id)).rowcount
            if not changed:
                return False
            db.execute("UPDATE membership_admissions SET tx_state = ?, tx_hash = COALESCE(?, tx_hash), "
                       "last_error = ?, updated_at = ? WHERE request_id = ?",
                       (task.get("state", "failed"), task.get("tx_hash"), error, at, request_id))
            self.audit(db, request_id, at, "approval_failed", detail=_tx_detail(task, error))
            return True

    def approving(self, limit=20):
        with self.connection() as db:
            rows = db.execute("SELECT request_id FROM membership_requests WHERE status = 'approving' "
                              "ORDER BY updated_at LIMIT ?", (limit,)).fetchall()
        return [r["request_id"] for r in rows]

    def approved_projection(self, org_id):
        with self.connection() as db:
            row = db.execute("SELECT a.projection FROM membership_admissions a JOIN membership_requests r "
                             "USING (request_id) WHERE a.org_id = ? AND r.status = 'approved'", (org_id,)).fetchone()
        return json.loads(row["projection"]) if row and row["projection"] else None


def _tx_detail(task, error):
    parts = [f"état={task.get('state', 'unknown')}"]
    if task.get("tx_hash"):
        parts.append(f"tx={task['tx_hash']}")
    if task.get("block_number") is not None:
        parts.append(f"bloc={task['block_number']}")
    if error:
        parts.append(error)
    return " ".join(parts)
