"""Stockage local de la passerelle (SQLite dans le volume de l'instance).

Tables : utilisateurs (hachage Argon2id uniquement), sessions (empreinte SHA-256 de
l'identifiant de session, jamais le jeton) et échecs de connexion (clés hachées).
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROLES = ("coordinator", "org_admin", "contributor", "reader")
USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    role          TEXT NOT NULL CHECK (role IN ({", ".join(repr(r) for r in ROLES)})),
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    sid_hash   TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(user_id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS login_failures (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scope    TEXT NOT NULL CHECK (scope IN ('user', 'client')),
    key_hash TEXT NOT NULL,
    at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_key ON login_failures(scope, key_hash, at);
"""


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_username(username: str) -> str:
    return username.strip().lower()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class User:
    user_id: str
    username: str
    password_hash: str
    role: str
    disabled: bool


@dataclass(frozen=True)
class SessionRow:
    user_id: str
    expires_at: int
    revoked_at: int | None


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=5)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------ utilisateurs
    def create_user(self, username: str, password_hash: str, role: str, *, disabled: bool = False) -> User:
        username = normalize_username(username)
        if not USERNAME_PATTERN.fullmatch(username):
            raise ValueError("identifiant invalide (3 à 64 caractères : a-z, 0-9, . _ -)")
        if role not in ROLES:
            raise ValueError("rôle inconnu")
        user = User(str(uuid.uuid4()), username, password_hash, role, disabled)
        now = utc_now_iso()
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (user.user_id, username, password_hash, role, int(disabled), now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("identifiant déjà utilisé") from exc
        return user

    def _user(self, row: sqlite3.Row | None) -> User | None:
        if row is None:
            return None
        return User(row["user_id"], row["username"], row["password_hash"], row["role"], bool(row["disabled"]))

    def get_user_by_username(self, username: str) -> User | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE username = ?", (normalize_username(username),)).fetchone()
        return self._user(row)

    def get_user(self, user_id: str) -> User | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._user(row)

    def list_users(self) -> list[User]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM users ORDER BY username").fetchall()
        return [self._user(r) for r in rows]

    def set_disabled(self, username: str, disabled: bool) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE users SET disabled = ?, updated_at = ? WHERE username = ?",
                (int(disabled), utc_now_iso(), normalize_username(username)),
            )
            if disabled and cur.rowcount:
                # Désactiver un compte ferme aussi ses sessions ouvertes.
                self._db.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL AND user_id = "
                    "(SELECT user_id FROM users WHERE username = ?)",
                    (int(time.time()), normalize_username(username)),
                )
        return cur.rowcount == 1

    def update_password_hash(self, user_id: str, password_hash: str) -> None:
        with self._lock:
            self._db.execute("UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
                             (password_hash, utc_now_iso(), user_id))

    # ------------------------------------------------------------ sessions
    def create_session(self, sid: str, user_id: str, created_at: int, expires_at: int) -> None:
        with self._lock:
            self._db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, NULL)",
                             (sha256_hex(sid), user_id, created_at, expires_at))

    def get_session(self, sid: str) -> SessionRow | None:
        with self._lock:
            row = self._db.execute("SELECT user_id, expires_at, revoked_at FROM sessions WHERE sid_hash = ?",
                                   (sha256_hex(sid),)).fetchone()
        return None if row is None else SessionRow(row["user_id"], row["expires_at"], row["revoked_at"])

    def revoke_session(self, sid: str, at: int) -> None:
        with self._lock:
            self._db.execute("UPDATE sessions SET revoked_at = ? WHERE sid_hash = ? AND revoked_at IS NULL",
                             (at, sha256_hex(sid)))

    def purge_sessions(self, before: int) -> None:
        with self._lock:
            self._db.execute("DELETE FROM sessions WHERE expires_at < ?", (before,))

    # ------------------------------------------------------------ échecs de connexion
    def record_failure(self, scope: str, key: str, at: int) -> None:
        with self._lock:
            self._db.execute("INSERT INTO login_failures (scope, key_hash, at) VALUES (?, ?, ?)",
                             (scope, sha256_hex(key), at))

    def failures_since(self, scope: str, key: str, since: int) -> tuple[int, int | None]:
        """Nombre d'échecs depuis `since` et date du plus ancien."""
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS n, MIN(at) AS first FROM login_failures WHERE scope = ? AND key_hash = ? AND at >= ?",
                (scope, sha256_hex(key), since),
            ).fetchone()
        return row["n"], row["first"]

    def clear_failures(self, scope: str, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM login_failures WHERE scope = ? AND key_hash = ?", (scope, sha256_hex(key)))

    def purge_failures(self, before: int) -> None:
        with self._lock:
            self._db.execute("DELETE FROM login_failures WHERE at < ?", (before,))
