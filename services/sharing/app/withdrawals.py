"""Retrait d'une publication par son producteur (SCRUM-51 / US-039).

    demande motivée ─▶ droits relus dans le registre (auteur = notre organisation, statut actif)
        ─▶ transaction `withdraw` du service blockchain (US-013) ─▶ reçu confirmé

États de la tâche : pending (issue inconnue, pas encore acceptée) ─▶ submitted ─▶ confirmed
                                                                         └─▶ reverted | failed

Règles :
- seul le producteur retire sa publication : l'auteur est relu dans le registre, jamais pris dans la requête ;
  le contrat le vérifie de nouveau (requireActivePublisher + auteur) ;
- le registre retire la publication entière ; seule sa dernière version peut être citée (contrôle du service
  blockchain, renvoyé tel quel en 409) ;
- `confirmed` uniquement sur reçu confirmé du registre : un retrait en attente ou reverté ne présente jamais
  la publication comme retirée ;
- la trace n'est pas effacée : la preuve de publication et l'événement de retrait restent dans le registre ;
  le motif reste local au producteur (aucun texte libre on-chain) ;
- le retrait arrête les **futures** récupérations (API d'échange, US-029) ; les copies déjà importées par
  les destinataires ne sont pas supprimées.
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

from app.publications import LedgerRejected, LedgerUnavailable

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
MAX_REASON = 280
ACTIVE_STATES = ("pending", "submitted", "confirmed")
SCHEMA = """
CREATE TABLE IF NOT EXISTS withdrawals (
    operation_id TEXT PRIMARY KEY,
    publication_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    request_hash TEXT NOT NULL,
    reason TEXT NOT NULL,
    requested_by TEXT,
    state TEXT NOT NULL,
    tx_hash TEXT,
    block_number INTEGER,
    confirmed_at TEXT,
    failure TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS withdrawals_publication ON withdrawals (publication_id, created_at);
"""
# Motifs de refus du service blockchain traduits sans détail technique.
REJECTIONS = {
    "CONFLICT": "Seule la dernière version de la publication peut être citée : le registre retire la publication entière.",
    "ORG_NOT_ACTIVE": "Organisation suspendue dans le registre : retrait impossible.",
    "ACCESS_DENIED": "Le registre refuse : seule l'organisation autrice peut retirer cette publication.",
    "NOT_FOUND": "Publication inconnue du registre.",
    "CHAIN_UNREACHABLE": "Registre blockchain injoignable : retrait non envoyé.",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _invalid(pointer: str, message: str) -> ProblemError:
    return ProblemError("VALIDATION_FAILED", message, errors=[{"pointer": pointer, "message": message}])


def parse_request(publication_id: str, version: str, body: object) -> tuple[str, int, str]:
    if not BYTES32.fullmatch(publication_id or ""):
        raise _invalid("/publication_id", "publication_id attendu (0x + 64 hexadécimaux minuscules)")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", version or "") or int(version) > 65535:
        raise _invalid("/version", "version attendue (1 à 65535)")
    if body is None:
        body = {}
    if not isinstance(body, dict) or set(body) - {"reason"}:
        raise _invalid("/", "seul le champ reason est accepté")
    reason = body.get("reason", "")
    if not isinstance(reason, str):
        raise _invalid("/reason", "texte attendu")
    reason = " ".join(reason.split())  # pas de retour à la ligne ni de caractère de contrôle
    if len(reason) < 3 or len(reason) > MAX_REASON:
        raise _invalid("/reason", f"motif obligatoire, 3 à {MAX_REASON} caractères")
    return publication_id, int(version), reason


class WithdrawalStore:
    def __init__(self, data_dir: Path):
        self.path = Path(data_dir) / "withdrawals.sqlite3"
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self._db()) as db, db:
            db.executescript(SCHEMA)

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def claim(self, row: dict) -> tuple[dict, bool]:
        """Insère la demande ; même operation_id → même tâche ; un retrait actif par publication."""
        with self._lock, closing(self._db()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute("SELECT * FROM withdrawals WHERE operation_id = ?",
                                      (row["operation_id"],)).fetchone()
                if existing is not None:
                    db.execute("COMMIT")
                    if existing["request_hash"] != row["request_hash"]:
                        raise ProblemError("IDEMPOTENCY_CONFLICT", "Même clé pour un autre retrait.")
                    return dict(existing), False
                active = db.execute(
                    f"SELECT operation_id FROM withdrawals WHERE publication_id = ? AND state IN "
                    f"({', '.join('?' * len(ACTIVE_STATES))})", (row["publication_id"], *ACTIVE_STATES)).fetchone()
                if active is not None:
                    db.execute("COMMIT")
                    raise ProblemError("CONFLICT", "Un retrait de cette publication est déjà en cours ou confirmé.")
                now = _now()
                values = {**row, "state": "pending", "created_at": now, "updated_at": now}
                db.execute(f"INSERT INTO withdrawals ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                           tuple(values.values()))
                db.execute("COMMIT")
                return values, True
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def update(self, operation_id: str, **fields) -> dict:
        fields["updated_at"] = _now()
        with self._lock, closing(self._db()) as db:
            db.execute(f"UPDATE withdrawals SET {', '.join(f'{k} = ?' for k in fields)} WHERE operation_id = ?",
                       (*fields.values(), operation_id))
            return dict(db.execute("SELECT * FROM withdrawals WHERE operation_id = ?", (operation_id,)).fetchone())

    def latest(self, publication_id: str) -> dict | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT * FROM withdrawals WHERE publication_id = ? ORDER BY created_at DESC, rowid DESC "
                             "LIMIT 1", (publication_id,)).fetchone()
        return dict(row) if row else None


def view(row: dict) -> dict:
    out = {k: row[k] for k in ("operation_id", "publication_id", "version", "state", "reason", "created_at",
                               "updated_at")}
    if row.get("tx_hash"):
        out["tx"] = {"tx_hash": row["tx_hash"]}
        if row.get("block_number") is not None:
            out["tx"]["block_number"] = row["block_number"]
        if row.get("confirmed_at"):
            out["tx"]["confirmed_at"] = row["confirmed_at"]
    if row.get("failure"):
        out["failure"] = row["failure"]
    return out


class Withdrawer:
    def __init__(self, store: WithdrawalStore, ledger, chain, *, org_id: str):
        """`ledger` : client du service blockchain, ou fonction qui le rend (relu à chaque appel)."""
        self.store, self._ledger, self.chain, self.org_id = store, ledger, chain, org_id

    @property
    def ledger(self):
        return self._ledger() if callable(self._ledger) and not hasattr(self._ledger, "submit") else self._ledger

    def request(self, publication_id: str, version: int, reason: str, operation_id: str, user: str | None) -> tuple[dict, bool]:
        digest = hashlib.sha256(json.dumps([publication_id, version, reason]).encode()).hexdigest()
        row = {"operation_id": operation_id, "publication_id": publication_id, "version": version,
               "request_hash": digest, "reason": reason, "requested_by": user}
        existing = self.store.latest(publication_id)
        if existing is None or existing["operation_id"] != operation_id:
            self._check_rights(publication_id, version)  # nouvelle demande seulement ; une reprise reste lisible
        claimed, started = self.store.claim(row)
        if started:
            claimed = self._submit(claimed)
        else:
            claimed = self.refresh(claimed)
        return view(claimed), started

    def _check_rights(self, publication_id: str, version: int) -> None:
        proof = self.chain.proof(publication_id, version)  # NOT_FOUND / CHAIN_UNREACHABLE propagés
        if proof.get("author_org_id") != self.org_id:
            raise ProblemError("ACCESS_DENIED", "Seule l'organisation autrice peut retirer cette publication.")
        if proof.get("status") == "withdrawn":
            raise ProblemError("CONFLICT", "Publication déjà retirée dans le registre.")
        if proof.get("status") != "active":
            raise ProblemError("CHAIN_UNREACHABLE", "Statut de la publication illisible : retrait non envoyé.")

    def _submit(self, row: dict) -> dict:
        body = {"action": "withdraw", "publication_id": row["publication_id"], "version": row["version"]}
        try:
            task = self.ledger.submit(row["operation_id"], body)
        except LedgerRejected as exc:
            return self.store.update(row["operation_id"], state="failed",
                                     failure=REJECTIONS.get(exc.code, "Retrait refusé par le service blockchain."))
        except LedgerUnavailable:
            return row  # issue inconnue : reste pending, relu (ou renvoyé, même clé) à la prochaine lecture
        return self._apply(row, task)

    def _apply(self, row: dict, task: dict) -> dict:
        state = task.get("state")
        fields = {}
        if task.get("tx_hash"):
            fields["tx_hash"] = str(task["tx_hash"]).lower()
        if state == "confirmed":
            fields.update(state="confirmed", block_number=task.get("block_number"), confirmed_at=task.get("confirmed_at"))
        elif state == "reverted":
            fields.update(state="reverted", failure="Transaction rejetée par le registre : publication non retirée.")
        elif state == "failed":
            fields.update(state="failed", failure="Échec d'envoi de la transaction : publication non retirée.")
        elif state in ("pending", "submitted"):
            fields["state"] = "submitted" if task.get("tx_hash") else row["state"]
        if not fields:
            return row
        return self.store.update(row["operation_id"], **fields)

    def refresh(self, row: dict) -> dict:
        if row["state"] not in ("pending", "submitted"):
            return row
        try:
            task = self.ledger.get(row["operation_id"])
        except LedgerUnavailable:
            return row
        if task is None:  # jamais reçue par le service blockchain : renvoi idempotent (même operation_id)
            return self._submit(row) if row["state"] == "pending" else row
        return self._apply(row, task)

    def current(self, publication_id: str) -> dict:
        row = self.store.latest(publication_id)
        if row is None:
            raise ProblemError("NOT_FOUND", "Aucun retrait demandé pour cette publication.")
        return view(self.refresh(row))
