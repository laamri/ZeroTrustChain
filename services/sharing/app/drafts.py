"""Brouillons de partage (US-021) : sélection, destinataires vérifiés et instantané filtré figé.

L'instantané `cti-share/filtered-event/v1` est copié à la création et n'est plus jamais relu dans MISP :
une modification ultérieure de l'événement ne change pas silencieusement le brouillon. Le brouillon reçoit
dès sa création son identifiant de publication (bytes32 aléatoire, ADR-001 D2) et sa version ; il reste à
l'état `draft` jusqu'au chiffrement (US-022/023) et à la publication (US-026).
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.packets import canonical_json

UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
UUID_ANY = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
MAX_RECIPIENTS = 32
MAX_SELECTION = 5000
MAX_VERSION = 65535


class StateConflict(Exception):
    """Transition refusée : l'état enregistré n'est pas celui attendu (tâche déjà avancée ailleurs)."""

    def __init__(self, current: str | None):
        super().__init__(current or "introuvable")
        self.current = current


class DraftInvalid(ValueError):
    def __init__(self, errors: list[dict[str, str]]):
        super().__init__("; ".join(f"{e['pointer']}: {e['message']}" for e in errors))
        self.errors = errors


@dataclass(frozen=True)
class DraftRequest:
    source_event_uuid: str
    selected_attribute_uuids: tuple[str, ...]
    include_tags: bool
    include_attack: bool
    recipients: tuple[str, ...]
    previous: dict | None

    def fingerprint(self) -> str:
        body = {"source_event_uuid": self.source_event_uuid, "selected": list(self.selected_attribute_uuids),
                "include_tags": self.include_tags, "include_attack": self.include_attack,
                "recipients": list(self.recipients), "previous": self.previous}
        return hashlib.sha256(canonical_json(body)).hexdigest()

    def cti_request(self) -> dict:
        return {"source_event_uuid": self.source_event_uuid,
                "selected_attribute_uuids": list(self.selected_attribute_uuids),
                "include_tags": self.include_tags, "include_attack": self.include_attack}


def parse_draft_request(raw: object, own_org_id: str) -> DraftRequest:
    if not isinstance(raw, dict):
        raise DraftInvalid([{"pointer": "", "message": "objet JSON attendu"}])
    allowed = {"source_event_uuid", "selected_attribute_uuids", "include_tags", "include_attack", "recipients", "previous",
               "confirm_recipients"}
    errors = [{"pointer": f"/{k}", "message": "champ inconnu"} for k in sorted(set(raw) - allowed)]
    event_uuid = str(raw.get("source_event_uuid", "")).lower()
    if not UUID_ANY.fullmatch(event_uuid):
        errors.append({"pointer": "/source_event_uuid", "message": "UUID d'événement attendu"})
    selected = raw.get("selected_attribute_uuids")
    picked: list[str] = []
    if not isinstance(selected, list) or not selected or len(selected) > MAX_SELECTION:
        errors.append({"pointer": "/selected_attribute_uuids", "message": "choisissez au moins un attribut"})
    else:
        for i, value in enumerate(selected):
            value = str(value).lower()
            if not UUID_ANY.fullmatch(value):
                errors.append({"pointer": f"/selected_attribute_uuids/{i}", "message": "UUID attendu"})
            elif value in picked:
                errors.append({"pointer": f"/selected_attribute_uuids/{i}", "message": "attribut en double"})
            else:
                picked.append(value)
    flags = []
    for name in ("include_tags", "include_attack"):
        value = raw.get(name, True)
        if not isinstance(value, bool):
            errors.append({"pointer": f"/{name}", "message": "booléen attendu"})
        flags.append(value is True)
    recipients = raw.get("recipients")
    chosen: list[str] = []
    if not isinstance(recipients, list) or not recipients:
        errors.append({"pointer": "/recipients", "message": "au moins un destinataire est obligatoire"})
    elif len(recipients) > MAX_RECIPIENTS:
        errors.append({"pointer": "/recipients", "message": f"{MAX_RECIPIENTS} destinataires au plus"})
    else:
        for i, value in enumerate(recipients):
            value = str(value).strip().lower()
            if not BYTES32.fullmatch(value):
                errors.append({"pointer": f"/recipients/{i}", "message": "identifiant d'organisation invalide"})
            elif value == own_org_id:
                errors.append({"pointer": f"/recipients/{i}", "message": "votre organisation ne peut pas être destinataire"})
            elif value in chosen:
                errors.append({"pointer": f"/recipients/{i}", "message": "destinataire en double"})
            else:
                chosen.append(value)
    previous = raw.get("previous")
    if previous is not None:
        if (not isinstance(previous, dict) or set(previous) != {"publication_id", "version"}
                or not BYTES32.fullmatch(str(previous.get("publication_id", "")))
                or not isinstance(previous.get("version"), int) or isinstance(previous.get("version"), bool)
                or not 1 <= previous["version"] < MAX_VERSION):
            errors.append({"pointer": "/previous", "message": "{publication_id, version} attendu"})
            previous = None
        else:
            previous = {"publication_id": previous["publication_id"], "version": previous["version"]}
        if raw.get("confirm_recipients") is not True:
            errors.append({"pointer": "/confirm_recipients", "message": "Confirmez explicitement les destinataires de la correction."})
    elif "confirm_recipients" in raw:
        errors.append({"pointer": "/confirm_recipients", "message": "Confirmation réservée aux corrections."})
    if errors:
        raise DraftInvalid(errors[:50])
    return DraftRequest(event_uuid, tuple(picked), flags[0], flags[1], tuple(chosen), previous)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DraftStore:
    def __init__(self, data_dir: Path):
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "drafts.sqlite3"
        self.lock = threading.Lock()  # une création à la fois : pas de double brouillon pour une même clé
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS drafts ("
                " draft_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE, request_sha256 TEXT NOT NULL,"
                " state TEXT NOT NULL, publication_id TEXT NOT NULL, version INTEGER NOT NULL,"
                " document TEXT NOT NULL, snapshot TEXT NOT NULL, snapshot_sha256 TEXT NOT NULL,"
                " recipient_keys TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL,"
                " UNIQUE (publication_id, version))"
            )
            # US-026 : clé d'idempotence de la publication et operation_id de la transaction du registre.
            columns = {row[1] for row in db.execute("PRAGMA table_info(drafts)")}
            for name in ("publish_operation_id", "ledger_operation_id"):
                if name not in columns:
                    db.execute(f"ALTER TABLE drafts ADD COLUMN {name} TEXT")
            # US-037 : bail de traitement (un seul worker par tâche) et reprises automatiques bornées.
            for name, kind in (("lease_owner", "TEXT"), ("lease_until", "REAL"), ("attempts", "INTEGER NOT NULL DEFAULT 0"),
                               ("next_attempt_at", "REAL")):
                if name not in columns:
                    db.execute(f"ALTER TABLE drafts ADD COLUMN {name} {kind}")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS drafts_publish_operation ON drafts (publish_operation_id)")

    def _db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def by_operation(self, operation_id: str) -> tuple[str, dict] | None:
        with self._db() as db:
            row = db.execute("SELECT request_sha256, document FROM drafts WHERE operation_id = ?", (operation_id,)).fetchone()
        return (row[0], json.loads(row[1])) if row else None

    def get(self, draft_id: str) -> dict | None:
        with self._db() as db:
            row = db.execute("SELECT document FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def by_version(self, publication_id: str, version: int) -> dict | None:
        with self._db() as db:
            row = db.execute("SELECT document FROM drafts WHERE publication_id = ? AND version = ?",
                             (publication_id, version)).fetchone()
        return json.loads(row[0]) if row else None

    def preview(self, draft_id: str) -> dict | None:
        with self._db() as db:
            row = db.execute("SELECT document, snapshot, snapshot_sha256, recipient_keys FROM drafts WHERE draft_id = ?",
                             (draft_id,)).fetchone()
        if row is None:
            return None
        return {"draft": json.loads(row[0]), "snapshot": json.loads(row[1]), "snapshot_sha256": row[2],
                "recipients": json.loads(row[3])}

    def next_version(self, previous: dict | None) -> tuple[str, int]:
        """Nouvelle publication (bytes32 aléatoire, v1) ou version suivante d'une publication de cette organisation."""
        if previous is None:
            return "0x" + secrets.token_hex(32), 1
        with self._db() as db:
            known = db.execute("SELECT MAX(version) FROM drafts WHERE publication_id = ?",
                               (previous["publication_id"],)).fetchone()[0]
        if known is None:
            raise LookupError("publication inconnue de cette organisation")
        if known != previous["version"]:
            raise ValueError("une version plus récente existe déjà")
        return previous["publication_id"], previous["version"] + 1

    def create(self, request: DraftRequest, operation_id: str, user_id: str, snapshot: dict,
               recipient_keys: list[dict]) -> dict:
        publication_id, version = self.next_version(request.previous)
        stamp = now_iso()
        draft_id = str(uuid.uuid4())
        document = {
            "draft_id": draft_id, "operation_id": operation_id, "state": "draft",
            "source_event_uuid": request.source_event_uuid,
            "selected_attribute_uuids": list(request.selected_attribute_uuids),
            "include_tags": request.include_tags, "include_attack": request.include_attack,
            "recipients": list(request.recipients), "previous": request.previous,
            "publication_id": publication_id, "version": version,
            "created_by": user_id, "created_at": stamp, "updated_at": stamp,
        }
        snapshot_bytes = canonical_json(snapshot)
        with self._db() as db:
            db.execute(
                "INSERT INTO drafts (draft_id, operation_id, request_sha256, state, publication_id, version, document,"
                " snapshot, snapshot_sha256, recipient_keys, created_by, created_at)"
                " VALUES (?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?)",
                (draft_id, operation_id, request.fingerprint(), publication_id, version, json.dumps(document),
                 snapshot_bytes.decode("utf-8"), hashlib.sha256(snapshot_bytes).hexdigest(),
                 json.dumps(recipient_keys), user_id, stamp))
        return document

    # ------------------------------------------------------------------ publication (US-026)
    def claim_publication(self, draft_id: str, operation_id: str) -> tuple[dict, bool] | None:
        """Réserve le brouillon pour une publication.

        Renvoie (document, True) au premier appel, (document, False) si une publication du brouillon a
        déjà été demandée (même clé ou non : une seule publication logique par brouillon), None si le
        brouillon n'existe pas. Une clé déjà utilisée pour un autre brouillon lève LookupError.
        """
        with self.lock, self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                other = db.execute("SELECT draft_id FROM drafts WHERE publish_operation_id = ?", (operation_id,)).fetchone()
                if other is not None and other[0] != draft_id:
                    raise LookupError("clé d'idempotence déjà utilisée pour un autre brouillon")
                row = db.execute("SELECT document, publish_operation_id FROM drafts WHERE draft_id = ?",
                                 (draft_id,)).fetchone()
                if row is None:
                    return None
                if row[1] is not None:
                    return json.loads(row[0]), False
                db.execute("UPDATE drafts SET publish_operation_id = ? WHERE draft_id = ?", (operation_id, draft_id))
                db.execute("COMMIT")
                return json.loads(row[0]), True
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")

    def publish_operation(self, draft_id: str) -> str | None:
        with self._db() as db:
            row = db.execute("SELECT publish_operation_id FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return row[0] if row else None

    def ledger_operation(self, draft_id: str) -> str | None:
        with self._db() as db:
            row = db.execute("SELECT ledger_operation_id FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return row[0] if row else None

    # ------------------------------------------------------------------ reprise (US-037)
    def acquire(self, draft_id: str, owner: str, ttl_s: float, now: float) -> bool:
        """Bail exclusif sur la tâche : un seul worker (de ce processus ou d'un autre) la traite à la fois."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                changed = db.execute(
                    "UPDATE drafts SET lease_owner = ?, lease_until = ? WHERE draft_id = ? AND "
                    "(lease_owner IS NULL OR lease_until IS NULL OR lease_until < ? OR lease_owner = ?)",
                    (owner, now + ttl_s, draft_id, now, owner)).rowcount
                db.execute("COMMIT")
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")
        return changed == 1

    def release(self, draft_id: str, owner: str) -> None:
        with self._db() as db:
            db.execute("UPDATE drafts SET lease_owner = NULL, lease_until = NULL WHERE draft_id = ? AND lease_owner = ?",
                       (draft_id, owner))

    def lease(self, draft_id: str) -> tuple[str | None, float | None]:
        with self._db() as db:
            row = db.execute("SELECT lease_owner, lease_until FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return (row[0], row[1]) if row else (None, None)

    def pending_recovery(self, now: float, limit: int = 50) -> list[tuple[str, str, int]]:
        """Tâches dont la publication a été demandée et qui ne sont pas terminées : (draft_id, état, tentatives)."""
        with self._db() as db:
            rows = db.execute(
                "SELECT draft_id, state, attempts FROM drafts WHERE publish_operation_id IS NOT NULL AND "
                "(state IN ('draft', 'prepared', 'submitted', 'confirmed') OR "
                " (state = 'failed' AND next_attempt_at IS NOT NULL AND next_attempt_at <= ?)) "
                "AND (lease_until IS NULL OR lease_until < ?) ORDER BY created_at LIMIT ?",
                (now, now, limit)).fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    def schedule_retry(self, draft_id: str, next_attempt_at: float | None, *, reset: bool = False) -> int:
        """Planifie (ou annule, None) la prochaine reprise automatique ; renvoie le nombre de tentatives."""
        with self._db() as db:
            if reset:
                db.execute("UPDATE drafts SET attempts = 0 WHERE draft_id = ?", (draft_id,))
            db.execute("UPDATE drafts SET next_attempt_at = ? WHERE draft_id = ?", (next_attempt_at, draft_id))
            return db.execute("SELECT attempts FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()[0]

    def count_attempt(self, draft_id: str) -> int:
        with self._db() as db:
            db.execute("UPDATE drafts SET attempts = attempts + 1, next_attempt_at = NULL WHERE draft_id = ?", (draft_id,))
            return db.execute("SELECT attempts FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()[0]

    def clear_ledger_operation(self, draft_id: str) -> None:
        """Transaction définitivement rejetée : la reprise utilisera une nouvelle opération (jamais l'ancienne)."""
        with self._db() as db:
            db.execute("UPDATE drafts SET ledger_operation_id = NULL WHERE draft_id = ? AND state = 'failed'", (draft_id,))

    def advance(self, draft_id: str, state: str, *, expect: tuple[str, ...], ledger_operation_id: str | None = None,
                **fields) -> dict:
        """Transition atomique de la tâche : n'écrit que si l'état enregistré est dans `expect`."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT state, document FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
                if row is None or row[0] not in expect:
                    raise StateConflict(row[0] if row else None)
                document = json.loads(row[1])
                document.update(fields)
                document["state"] = state
                document["updated_at"] = now_iso()
                if state != "failed":
                    document.pop("failure", None)
                db.execute("UPDATE drafts SET state = ?, document = ?, ledger_operation_id = COALESCE(?, ledger_operation_id)"
                           " WHERE draft_id = ?", (state, json.dumps(document), ledger_operation_id, draft_id))
                db.execute("COMMIT")
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")
        return document
