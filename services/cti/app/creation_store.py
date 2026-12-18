"""Registre local des créations (US-019) : une clé d'idempotence = un seul événement MISP.

La clé est liée à l'empreinte du corps demandé : la rejouer avec le même corps renvoie le même
événement, la rejouer avec un autre corps est refusé. Seuls des identifiants et une empreinte sont
conservés ici, jamais le contenu CTI.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Creation:
    key: str
    event_uuid: str
    fingerprint: str
    user_id: str
    created: bool


class CreationStore:
    def __init__(self, data_dir: Path):
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "creations.sqlite3"
        # Sérialise les créations de ce processus : deux reprises simultanées ne créent qu'un événement.
        self.lock = threading.Lock()
        with closing(self._connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS creations ("
                " idempotency_key TEXT PRIMARY KEY, event_uuid TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL,"
                " user_id TEXT NOT NULL, requested_at INTEGER NOT NULL, created_at INTEGER)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def get(self, key: str) -> Creation | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT idempotency_key, event_uuid, fingerprint, user_id, created_at FROM creations"
                " WHERE idempotency_key = ?", (key,)
            ).fetchone()
        if row is None:
            return None
        return Creation(row[0], row[1], row[2], row[3], row[4] is not None)

    def reserve(self, key: str, event_uuid: str, fingerprint: str, user_id: str) -> Creation:
        """Enregistre la demande avant l'appel à MISP ; renvoie l'entrée existante si la clé est connue."""
        with closing(self._connect()) as db:
            db.execute(
                "INSERT OR IGNORE INTO creations (idempotency_key, event_uuid, fingerprint, user_id, requested_at)"
                " VALUES (?, ?, ?, ?, ?)", (key, event_uuid, fingerprint, user_id, int(time.time()))
            )
        found = self.get(key)
        assert found is not None
        return found

    def mark_created(self, key: str) -> None:
        with closing(self._connect()) as db:
            db.execute("UPDATE creations SET created_at = ? WHERE idempotency_key = ? AND created_at IS NULL",
                       (int(time.time()), key))
