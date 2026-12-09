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
-- Invitations (US-016) : empreinte SHA-256 du jeton uniquement, usage unique, durée bornée.
CREATE TABLE IF NOT EXISTS activations (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(user_id),
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS activations_user ON activations(user_id);
"""

USER_STATUSES = ("active", "invited", "invitation_expired", "disabled")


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
class UserStatus:
    """Vue d'un compte pour l'administration : jamais de hachage ni de jeton."""
    user_id: str
    username: str
    role: str
    status: str
    created_at: str
    invitation_expires_at: int | None
    invitable: bool  # au moins une invitation, jamais activé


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

    def _revoke_sessions(self, user_id: str, now: int) -> None:
        self._db.execute("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL AND user_id = ?", (now, user_id))

    def set_role(self, user_id: str, role: str) -> bool:
        """Change le rôle et ferme les sessions ouvertes (elles portent l'ancien rôle)."""
        if role not in ROLES:
            raise ValueError("rôle inconnu")
        with self._lock:
            cur = self._db.execute("UPDATE users SET role = ?, updated_at = ? WHERE user_id = ? AND role != ?",
                                   (role, utc_now_iso(), user_id, role))
            if cur.rowcount:
                self._revoke_sessions(user_id, int(time.time()))
        return cur.rowcount == 1

    def set_disabled_by_id(self, user_id: str, disabled: bool) -> None:
        """Désactiver ferme les sessions et annule l'invitation en cours."""
        now = int(time.time())
        with self._lock:
            self._db.execute("UPDATE users SET disabled = ?, updated_at = ? WHERE user_id = ?",
                             (int(disabled), utc_now_iso(), user_id))
            if disabled:
                self._revoke_sessions(user_id, now)
                self._db.execute("UPDATE activations SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL "
                                 "AND revoked_at IS NULL", (now, user_id))

    # ------------------------------------------------------------ invitations (US-016)
    def issue_activation(self, user_id: str, token: str, *, created_by: str, now: int, expires_at: int) -> None:
        """Nouvelle invitation : toute invitation encore utilisable du compte est annulée."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("UPDATE activations SET revoked_at = ? WHERE user_id = ? AND used_at IS NULL "
                                 "AND revoked_at IS NULL", (now, user_id))
                self._db.execute("INSERT INTO activations VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                                 (sha256_hex(token), user_id, created_by, now, expires_at))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def consume_activation(self, token: str, password_hash: str, now: int) -> User | None:
        """Usage unique et atomique : un jeton inconnu, expiré, annulé ou déjà utilisé renvoie None."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT user_id FROM activations WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL "
                    "AND expires_at > ?", (sha256_hex(token), now)).fetchone()
                if row is None:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute("UPDATE activations SET used_at = ? WHERE token_hash = ?", (now, sha256_hex(token)))
                self._db.execute("UPDATE users SET password_hash = ?, disabled = 0, updated_at = ? WHERE user_id = ?",
                                 (password_hash, utc_now_iso(), row["user_id"]))
                user = self._db.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return self._user(user)

    def user_statuses(self, now: int, user_id: str | None = None) -> list[UserStatus]:
        query = (
            "SELECT u.user_id, u.username, u.role, u.disabled, u.created_at, "
            " (SELECT COUNT(*) FROM activations a WHERE a.user_id = u.user_id) AS invitations, "
            " (SELECT COUNT(*) FROM activations a WHERE a.user_id = u.user_id AND a.used_at IS NOT NULL) AS used, "
            " (SELECT MAX(a.expires_at) FROM activations a WHERE a.user_id = u.user_id AND a.used_at IS NULL "
            "   AND a.revoked_at IS NULL AND a.expires_at > ?) AS pending_until, "
            " (SELECT a.revoked_at IS NULL FROM activations a WHERE a.user_id = u.user_id "
            "   ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1) AS last_not_revoked "
            "FROM users u"
        )
        params: tuple = (now,)
        if user_id is not None:
            query += " WHERE u.user_id = ?"
            params += (user_id,)
        with self._lock:
            rows = self._db.execute(query + " ORDER BY u.username", params).fetchall()
        result = []
        for r in rows:
            invitable = r["invitations"] > 0 and r["used"] == 0
            if not r["disabled"]:
                status = "active"
            elif invitable and r["pending_until"] is not None:
                status = "invited"
            elif invitable and r["last_not_revoked"]:
                status = "invitation_expired"
            else:
                status = "disabled"
            result.append(UserStatus(r["user_id"], r["username"], r["role"], status, r["created_at"],
                                     r["pending_until"] if status == "invited" else None, invitable))
        return result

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
