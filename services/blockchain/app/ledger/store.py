"""Suivi persistant des soumissions (SQLite, volume /data du service).

Une ligne par operation_id (clé d'idempotence) : état pending → submitted → confirmed | reverted,
ou failed si rien n'a été envoyé (ou envoi incertain). Aucune clé ni donnée signée n'est stockée.
"""
from __future__ import annotations

import sqlite3
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tx_tasks (
    operation_id   TEXT PRIMARY KEY,
    request_sha256 TEXT NOT NULL,
    action         TEXT NOT NULL,
    caller         TEXT NOT NULL,
    signer         TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('pending','submitted','confirmed','reverted','failed')),
    tx_hash        TEXT,
    nonce          INTEGER,
    block_number   INTEGER,
    confirmed_at   TEXT,
    revert_reason  TEXT CHECK (revert_reason IS NULL OR length(revert_reason) <= 200),
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tx_tasks_open ON tx_tasks(state) WHERE state IN ('pending', 'submitted');
-- US-041 : publication visée par une tâche (références publiques seulement), pour la chronologie.
CREATE TABLE IF NOT EXISTS tx_subjects (
    operation_id   TEXT PRIMARY KEY REFERENCES tx_tasks(operation_id),
    publication_id TEXT NOT NULL,
    version        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tx_subjects_publication ON tx_subjects(publication_id);
"""
COLUMNS = ("operation_id", "request_sha256", "action", "caller", "signer", "state", "tx_hash", "nonce",
           "block_number", "confirmed_at", "revert_reason", "created_at", "updated_at")


@dataclass
class Task:
    operation_id: str
    request_sha256: str
    action: str
    caller: str
    signer: str
    state: str
    tx_hash: str | None
    nonce: int | None
    block_number: int | None
    confirmed_at: str | None
    revert_reason: str | None
    created_at: str
    updated_at: str

    def public(self) -> dict:
        """Représentation TxTask du contrat (blockchain.openapi.yaml) : champs absents omis."""
        out = {"operation_id": self.operation_id, "state": self.state}
        for key in ("tx_hash", "block_number", "confirmed_at", "revert_reason"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        if self.state != "confirmed":  # jamais de date de confirmation hors état confirmé
            out.pop("confirmed_at", None)
        return out


class TaskExists(Exception):
    pass


class TxStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()

    def get(self, operation_id: str) -> Task | None:
        with self._lock:
            row = self._db.execute(f"SELECT {','.join(COLUMNS)} FROM tx_tasks WHERE operation_id = ?",
                                   (operation_id,)).fetchone()
        return Task(*row) if row else None

    def insert(self, task: Task, subject: tuple[str, int] | None = None) -> None:
        """Insère la tâche et, pour une commande de publication, sa référence (US-041) dans une même transaction."""
        values = asdict(task)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(f"INSERT INTO tx_tasks ({','.join(COLUMNS)}) VALUES ({','.join('?' * len(COLUMNS))})",
                                 tuple(values[c] for c in COLUMNS))
                if subject is not None:
                    self._db.execute("INSERT INTO tx_subjects VALUES (?, ?, ?)",
                                     (task.operation_id, subject[0].lower(), int(subject[1])))
            except sqlite3.IntegrityError:
                self._db.execute("ROLLBACK")
                raise TaskExists(task.operation_id) from None
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def tasks_for(self, publication_id: str, limit: int = 100) -> list[tuple[Task, int]]:
        """US-041 : tâches de cette instance visant une publication, avec la version visée, plus anciennes d'abord."""
        cols = ",".join(f"t.{c}" for c in COLUMNS)
        with self._lock:
            rows = self._db.execute(
                f"SELECT {cols}, s.version FROM tx_tasks t JOIN tx_subjects s ON s.operation_id = t.operation_id "
                "WHERE s.publication_id = ? ORDER BY t.created_at, t.operation_id LIMIT ?",
                (publication_id.lower(), limit)).fetchall()
        return [(Task(*r[:-1]), int(r[-1])) for r in rows]

    def update(self, operation_id: str, **fields) -> None:
        if not fields or not set(fields) <= set(COLUMNS) - {"operation_id"}:
            raise ValueError("champs inconnus")
        assignments = ", ".join(f"{k} = ?" for k in fields)
        with self._lock:
            self._db.execute(f"UPDATE tx_tasks SET {assignments} WHERE operation_id = ?", (*fields.values(), operation_id))

    def open_tasks(self, limit: int = 50) -> list[Task]:
        with self._lock:
            rows = self._db.execute(
                f"SELECT {','.join(COLUMNS)} FROM tx_tasks WHERE state = 'submitted' "
                "OR (state = 'failed' AND tx_hash IS NOT NULL AND block_number IS NULL) ORDER BY created_at LIMIT ?",
                (limit,)).fetchall()
        return [Task(*r) for r in rows]
