"""Index local reconstruisible des événements confirmés du registre (SCRUM-38 / US-027).

- Lit les événements des contrats **réels** du manifeste (les contrats simulés sont ignorés), par
  tranches de blocs, jusqu'à `tête − confirmations` ;
- chaque tranche est écrite **avec** le nouveau checkpoint dans une seule transaction SQLite : une
  interruption reprend au dernier checkpoint sûr, sans trou ni doublon (unicité `tx_hash + log_index`) ;
- une erreur RPC n'avance pas le checkpoint et rend l'état **dégradé** visible (`status()`), sans détail
  réseau ;
- `rebuild()` efface l'index et le checkpoint puis rejoue depuis le bloc de départ configuré (par défaut
  le bloc de déploiement du manifeste) : mêmes références, et rien d'autre que des arguments d'événements
  publics n'est stocké (aucune clé, aucun contenu CTI) ;
- chaque nouvelle version publiée dépose une **notification interne** (`proof_notifications`) ; une
  relecture ou une reconstruction ne la duplique pas.

Commandes : `python -m app.ledger.indexer catch-up | rebuild | status`.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ztc_auth import ProblemError

log = logging.getLogger("ztc.blockchain.indexer")
NOTIFIED_EVENTS = {"PublicationVersionPublished"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS chain_events (
    tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL, block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
    contract TEXT NOT NULL, event TEXT NOT NULL, args_json TEXT NOT NULL,
    PRIMARY KEY (tx_hash, log_index));
CREATE INDEX IF NOT EXISTS chain_events_block ON chain_events(block_number, log_index);
CREATE TABLE IF NOT EXISTS index_checkpoint (id INTEGER PRIMARY KEY CHECK (id = 1), last_block INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS index_state (id INTEGER PRIMARY KEY CHECK (id = 1), degraded INTEGER NOT NULL,
    last_error TEXT, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS proof_notifications (
    tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL, publication_id TEXT NOT NULL, version INTEGER NOT NULL,
    block_number INTEGER NOT NULL, created_at REAL NOT NULL, delivered_at REAL,
    PRIMARY KEY (tx_hash, log_index));
"""


def _public(value):
    """Arguments d'événement → JSON (bytes en hex) ; rien d'autre n'est conservé."""
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_public(v) for v in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str):
        return value.lower() if value.startswith("0x") else value
    raise TypeError(f"argument d'événement non pris en charge : {type(value).__name__}")


def _hex(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    text = str(value).lower()
    return text if text.startswith("0x") else "0x" + text


class EventIndexer:
    def __init__(self, ledger, db_path: Path, *, start_block: int | None = None, confirmations: int = 0,
                 batch_size: int = 500, clock=time.time) -> None:
        if confirmations < 0 or batch_size < 1:
            raise ValueError("confirmations ≥ 0 et taille de tranche ≥ 1")
        self.ledger, self.path = ledger, Path(db_path)
        self.start_block, self.confirmations, self.batch_size, self.clock = start_block, confirmations, batch_size, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    # ------------------------------------------------------------------ état
    def checkpoint(self) -> int | None:
        with self._db() as db:
            row = db.execute("SELECT last_block FROM index_checkpoint WHERE id = 1").fetchone()
        return None if row is None else int(row["last_block"])

    def status(self) -> dict:
        with self._db() as db:
            state = db.execute("SELECT degraded, last_error, updated_at FROM index_state WHERE id = 1").fetchone()
            events = db.execute("SELECT COUNT(*) FROM chain_events").fetchone()[0]
            pending = db.execute("SELECT COUNT(*) FROM proof_notifications WHERE delivered_at IS NULL").fetchone()[0]
        return {"checkpoint": self.checkpoint(), "events": events, "pending_notifications": pending,
                "degraded": bool(state and state["degraded"]), "last_error": state["last_error"] if state else None}

    def _set_state(self, degraded: bool, error: str | None) -> None:
        with self._db() as db:
            db.execute("INSERT INTO index_state VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET degraded=excluded.degraded,"
                       " last_error=excluded.last_error, updated_at=excluded.updated_at",
                       (int(degraded), error, self.clock()))

    # ------------------------------------------------------------------ lecture du registre
    def _sources(self):
        """(nom du contrat, contrat, noms d'événements, bloc de déploiement) pour chaque contrat réel."""
        manifest = self.ledger.ensure_ready()
        sources = []
        for name, entry in sorted(manifest["contracts"].items()):
            if entry.get("mock"):
                continue
            events = sorted(item["name"] for item in entry["abi"] if item.get("type") == "event")
            if events:
                sources.append((name, self.ledger._contract(name), events, int(entry.get("block_number", 0))))
        return sources

    def _first_block(self, sources) -> int:
        if self.start_block is not None:
            return self.start_block
        return min((s[3] for s in sources), default=0)

    def catch_up(self, *, max_batches: int | None = None) -> int:
        """Rattrape jusqu'à la tête sûre ; renvoie le nombre de nouveaux événements indexés."""
        with self._lock:
            try:
                sources = self._sources()
                self.ledger._require_chain_id()
                head = int(self.ledger.w3.eth.block_number) - self.confirmations
            except ProblemError:
                self._set_state(True, "CHAIN_UNREACHABLE")
                raise
            except Exception:  # noqa: BLE001 - nœud injoignable : aucun détail réseau
                self._set_state(True, "CHAIN_UNREACHABLE")
                raise ProblemError("CHAIN_UNREACHABLE", "Registre injoignable : index inchangé.") from None
            last = self.checkpoint()
            start = self._first_block(sources) if last is None else last + 1
            added, batches = 0, 0
            while start <= head and (max_batches is None or batches < max_batches):
                end = min(head, start + self.batch_size - 1)
                try:
                    logs = [(name, event, entry) for name, contract, events, _ in sources for event in events
                            for entry in getattr(contract.events, event).get_logs(from_block=start, to_block=end)]
                except Exception:  # noqa: BLE001
                    self._set_state(True, "CHAIN_UNREACHABLE")
                    raise ProblemError("CHAIN_UNREACHABLE", "Lecture des journaux interrompue : checkpoint conservé.") from None
                added += self._commit(logs, end)
                start, batches = end + 1, batches + 1
            self._set_state(False, None)
            return added

    def _commit(self, logs, end_block: int) -> int:
        """Écrit une tranche et son checkpoint de façon atomique."""
        rows = []
        for contract, event, entry in logs:
            block = int(entry["blockNumber"])
            if block > end_block:
                raise ProblemError("CHAIN_UNREACHABLE", "Journal hors de la tranche demandée.")
            args = {k: _public(v) for k, v in dict(entry["args"]).items()}
            rows.append((_hex(entry["transactionHash"]), int(entry["logIndex"]), block, _hex(entry["blockHash"]),
                         contract, event, json.dumps(args, sort_keys=True, separators=(",", ":")), args))
        rows.sort(key=lambda r: (r[2], r[1]))
        added = 0
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                for tx, index, block, block_hash, contract, event, args_json, args in rows:
                    cur = db.execute("INSERT OR IGNORE INTO chain_events VALUES (?, ?, ?, ?, ?, ?, ?)",
                                     (tx, index, block, block_hash, contract, event, args_json))
                    added += cur.rowcount
                    if event in NOTIFIED_EVENTS:
                        db.execute("INSERT OR IGNORE INTO proof_notifications VALUES (?, ?, ?, ?, ?, ?, NULL)",
                                   (tx, index, args["publicationId"], int(args["version"]), block, self.clock()))
                db.execute("INSERT INTO index_checkpoint VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET last_block=excluded.last_block",
                           (end_block,))
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return added

    def rebuild(self) -> int:
        """Efface l'index et le checkpoint puis rejoue tout depuis le bloc de départ."""
        with self._lock:
            with self._db() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM chain_events")
                db.execute("DELETE FROM index_checkpoint")
                db.execute("COMMIT")
        return self.catch_up()

    # ------------------------------------------------------------------ lecture de l'index
    def events(self) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM chain_events ORDER BY block_number, log_index").fetchall()
        return [dict(r, args=json.loads(r["args_json"])) for r in rows]

    def candidates(self, recipient: str, *, limit: int = 2000) -> list[dict]:
        """US-030 : versions où `recipient` figure dans la liste publiée ou dans une mise à jour de destinataires.

        Références candidates seulement, plus récentes d'abord : les droits courants se relisent dans le
        registre (getProof). Un retrait ou un destinataire retiré n'efface pas la candidature ici.
        """
        recipient = recipient.lower()
        versions: dict[tuple[str, int], dict] = {}
        named: set[tuple[str, int]] = set()
        for event in self.events():
            args = event["args"]
            if event["event"] == "PublicationVersionPublished":
                key = (str(args.get("publicationId", "")).lower(), int(args.get("version", 0)))
                versions[key] = {"publication_id": key[0], "version": key[1],
                                 "author_org_id": str(args.get("authorOrgId", "")).lower(),
                                 "block_number": int(event["block_number"])}
                if recipient in [str(r).lower() for r in args.get("recipients") or []]:
                    named.add(key)
            elif event["event"] == "PublicationRecipientsUpdated":
                key = (str(args.get("publicationId", "")).lower(), int(args.get("version", 0)))
                if recipient in [str(r).lower() for r in args.get("newRecipients") or []]:
                    named.add(key)
        found = [versions[k] for k in named if k in versions]
        found.sort(key=lambda v: (v["block_number"], v["version"]), reverse=True)
        return found[:limit]

    def pending_notifications(self) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT tx_hash, log_index, publication_id, version, block_number FROM proof_notifications "
                              "WHERE delivered_at IS NULL ORDER BY block_number, log_index").fetchall()
        return [dict(r) for r in rows]

    def mark_delivered(self, tx_hash: str, log_index: int) -> None:
        with self._db() as db:
            db.execute("UPDATE proof_notifications SET delivered_at = ? WHERE tx_hash = ? AND log_index = ?",
                       (self.clock(), tx_hash, log_index))


def build_indexer(settings, ledger) -> EventIndexer | None:
    if ledger is None:
        return None
    return EventIndexer(ledger, settings.data_dir / "chain-index.sqlite3", start_block=settings.index_start_block,
                        confirmations=settings.index_confirmations)


def main(argv: list[str]) -> int:
    from app.config import load_settings
    from app.ledger import build_ledger

    if len(argv) != 1 or argv[0] not in {"catch-up", "rebuild", "status"}:
        print("usage : python -m app.ledger.indexer catch-up | rebuild | status", file=sys.stderr)
        return 2
    settings = load_settings()
    indexer = build_indexer(settings, build_ledger(settings))
    if indexer is None:
        print(json.dumps({"error": "CHAIN_UNREACHABLE", "detail": "RPC ou manifeste non configuré"}))
        return 1
    try:
        if argv[0] == "catch-up":
            indexer.catch_up()
        elif argv[0] == "rebuild":
            indexer.rebuild()
    except ProblemError as exc:
        print(json.dumps({"error": exc.code, **indexer.status()}))
        return 1
    print(json.dumps(indexer.status()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
