"""Persistance SQLite des demandes d'adhésion et des compteurs de limitation.

Les doublons actifs sont refusés par des index uniques partiels (status = 'pending') : deux dépôts
concurrents ne peuvent pas créer deux demandes en attente pour le même compte, la même raison
sociale ou le même contact. Seule l'empreinte SHA-256 du jeton de suivi est enregistrée.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3

from ztc_auth import ProblemError

SUMMARY = ("request_id", "status", "legal_name", "display_name", "submitted_at")
DETAIL = ("request_id", "status", "submitted_at", "updated_at", "legal_name", "contact_email", "display_name",
          "exchange_endpoint", "encryption_key", "request_signing_key", "publisher_account")


class MembershipStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS membership_requests (
                    request_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
                    legal_name TEXT NOT NULL, legal_name_key TEXT NOT NULL,
                    contact_email TEXT NOT NULL, contact_email_key TEXT NOT NULL,
                    display_name TEXT NOT NULL, exchange_endpoint TEXT NOT NULL,
                    encryption_key TEXT NOT NULL, request_signing_key TEXT NOT NULL,
                    publisher_account TEXT NOT NULL, publisher_account_key TEXT NOT NULL,
                    submitted_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    tracking_token_sha256 TEXT NOT NULL UNIQUE CHECK (length(tracking_token_sha256) = 64),
                    tracking_expires_at TEXT NOT NULL,
                    tracking_revoked_at TEXT);
                CREATE UNIQUE INDEX IF NOT EXISTS pending_account
                    ON membership_requests(publisher_account_key) WHERE status = 'pending';
                CREATE UNIQUE INDEX IF NOT EXISTS pending_legal_name
                    ON membership_requests(legal_name_key) WHERE status = 'pending';
                CREATE UNIQUE INDEX IF NOT EXISTS pending_contact
                    ON membership_requests(contact_email_key) WHERE status = 'pending';
                CREATE INDEX IF NOT EXISTS requests_by_status ON membership_requests(status, submitted_at);
                CREATE TABLE IF NOT EXISTS membership_hits (
                    bucket TEXT NOT NULL, client TEXT NOT NULL, at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS hits_by_client ON membership_hits(bucket, client, at);
            """)
        if os.name == "posix":
            path.chmod(0o600)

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

    def create(self, record):
        columns = ", ".join(record)
        marks = ", ".join("?" for _ in record)
        values = [json.dumps(v, sort_keys=True) if isinstance(v, dict) else v for v in record.values()]
        try:
            with self.connection(transaction=True) as db:
                db.execute(f"INSERT INTO membership_requests({columns}) VALUES ({marks})", values)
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
            raise ProblemError("CONFLICT", "Une demande en attente existe déjà pour cette entreprise.",
                               errors=[{"pointer": field, "message": "Déjà utilisé par une demande en attente."}]) from None

    def tracking(self, request_id):
        with self.connection() as db:
            row = db.execute("SELECT request_id, status, submitted_at, updated_at, tracking_token_sha256, "
                             "tracking_expires_at, tracking_revoked_at FROM membership_requests WHERE request_id = ?",
                             (request_id,)).fetchone()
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
            row = db.execute(f"SELECT {', '.join(DETAIL)} FROM membership_requests WHERE request_id = ?",
                             (request_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        for name in ("encryption_key", "request_signing_key"):
            result[name] = json.loads(result[name])
        return result
