"""SQLite persistence, immutable entries and durable, atomic replay reservations."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3

from ztc_auth import ProblemError


class DirectoryStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS directory_keys (
                    org_id TEXT PRIMARY KEY, kid TEXT NOT NULL, entry_json TEXT NOT NULL,
                    UNIQUE(org_id, kid));
                CREATE TABLE IF NOT EXISTS directory_operations (
                    caller TEXT NOT NULL, method TEXT NOT NULL, target TEXT NOT NULL,
                    operation_id TEXT NOT NULL, body_hash TEXT NOT NULL, org_id TEXT NOT NULL,
                    PRIMARY KEY(caller, method, target, operation_id),
                    FOREIGN KEY(org_id) REFERENCES directory_keys(org_id));
                CREATE TABLE IF NOT EXISTS directory_nonces (
                    org_id TEXT NOT NULL, nonce TEXT NOT NULL, expires REAL NOT NULL,
                    PRIMARY KEY(org_id, nonce));
                CREATE INDEX IF NOT EXISTS nonce_expiry ON directory_nonces(expires);
                CREATE TABLE IF NOT EXISTS directory_gateway_enrollments (
                    org_id TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE, record_json TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS directory_gateway_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, record_json TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS immutable_gateway_update BEFORE UPDATE ON directory_gateway_enrollments
                    BEGIN SELECT RAISE(ABORT, 'immutable gateway enrollment'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_gateway_delete BEFORE DELETE ON directory_gateway_enrollments
                    BEGIN SELECT RAISE(ABORT, 'immutable gateway enrollment'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_gateway_audit_update BEFORE UPDATE ON directory_gateway_audit
                    BEGIN SELECT RAISE(ABORT, 'immutable gateway audit'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_gateway_audit_delete BEFORE DELETE ON directory_gateway_audit
                    BEGIN SELECT RAISE(ABORT, 'immutable gateway audit'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_key_update BEFORE UPDATE ON directory_keys
                    BEGIN SELECT RAISE(ABORT, 'immutable directory entry'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_key_delete BEFORE DELETE ON directory_keys
                    BEGIN SELECT RAISE(ABORT, 'immutable directory entry'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_operation_update BEFORE UPDATE ON directory_operations
                    BEGIN SELECT RAISE(ABORT, 'immutable directory operation'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_operation_delete BEFORE DELETE ON directory_operations
                    BEGIN SELECT RAISE(ABORT, 'immutable directory operation'); END;
            """)
        if os.name == "posix":
            path.chmod(0o600)

    @contextmanager
    def connection(self, *, transaction=False):
        db = None
        try:
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            if transaction:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if transaction:
                db.commit()
        except sqlite3.Error:
            if db is not None:
                db.rollback()
            raise ProblemError("INTERNAL", "Directory storage unavailable.") from None
        except Exception:
            if db is not None:
                db.rollback()
            raise
        finally:
            if db is not None:
                db.close()

    def reserve_nonce(self, org_id, nonce, now):
        with self.connection(transaction=True) as db:
            db.execute("DELETE FROM directory_nonces WHERE expires <= ?", (now,))
            exists = db.execute("SELECT 1 FROM directory_nonces WHERE org_id=? AND nonce=?",
                                (org_id, nonce)).fetchone()
            if exists:
                raise ProblemError("REPLAY_DETECTED")
            db.execute("INSERT INTO directory_nonces VALUES(?,?,?)", (org_id, nonce, now + 600))

    def declare(self, caller, target, operation_id, body_hash, build_entry):
        """External identity checks happen before this transaction, including retries."""
        scope = (caller, "POST", target, operation_id)
        with self.connection(transaction=True) as db:
            old = db.execute("SELECT * FROM directory_operations WHERE caller=? AND method=? AND target=? AND operation_id=?",
                             scope).fetchone()
            if old:
                if old["body_hash"] != body_hash:
                    raise ProblemError("IDEMPOTENCY_CONFLICT")
                row = db.execute("SELECT entry_json FROM directory_keys WHERE org_id=?", (old["org_id"],)).fetchone()
                if row is None:
                    raise ProblemError("INTERNAL", "Directory storage inconsistent.")
                return json.loads(row["entry_json"]), True
            if db.execute("SELECT 1 FROM directory_keys WHERE org_id=?", (caller,)).fetchone():
                raise ProblemError("CONFLICT")
            entry = build_entry()
            db.execute("INSERT INTO directory_keys VALUES(?,?,?)",
                       (caller, entry["kid"], json.dumps(entry, separators=(",", ":"))))
            db.execute("INSERT INTO directory_operations VALUES(?,?,?,?,?,?)", (*scope, body_hash, caller))
            return entry, False

    def read(self, org_id, kid):
        with self.connection() as db:
            row = db.execute("SELECT entry_json FROM directory_keys WHERE org_id=? AND kid=?", (org_id, kid)).fetchone()
            return json.loads(row["entry_json"]) if row else None

    def org_ids(self):
        """Organisations ayant publié une clé (listDirectory, US-020), dans un ordre stable."""
        with self.connection() as db:
            return [row["org_id"] for row in db.execute("SELECT org_id FROM directory_keys ORDER BY org_id")]

    def gateway_enrollment(self, org_id):
        with self.connection() as db:
            row = db.execute("SELECT record_json FROM directory_gateway_enrollments WHERE org_id=?", (org_id,)).fetchone()
            return json.loads(row[0]) if row else None

    def enroll_gateway(self, record):
        with self.connection(transaction=True) as db:
            row = db.execute("SELECT record_json FROM directory_gateway_enrollments WHERE org_id=?",
                             (record["org_id"],)).fetchone()
            if row:
                old = json.loads(row[0])
                if any(old[name] != record[name] for name in
                       ("org_id", "org_slug", "publisher_account", "public_key")):
                    raise ProblemError("CONFLICT", "Gateway enrollment already exists; replacement requires review.")
                return old, True
            encoded = json.dumps(record, sort_keys=True)
            if db.execute("SELECT 1 FROM directory_gateway_enrollments WHERE public_key=?", (record["public_key"],)).fetchone():
                raise ProblemError("CONFLICT", "Gateway key already enrolled for another organization.")
            db.execute("INSERT INTO directory_gateway_enrollments VALUES (?,?,?)", (record["org_id"], record["public_key"], encoded))
            db.execute("INSERT INTO directory_gateway_audit(record_json) VALUES (?)", (encoded,))
            return record, False
    def current(self, org_id):
        """Clé de chiffrement déclarée par l'organisation (une seule par organisation, immuable)."""
        with self.connection() as db:
            row = db.execute("SELECT entry_json FROM directory_keys WHERE org_id=?", (org_id,)).fetchone()
            return json.loads(row["entry_json"]) if row else None
