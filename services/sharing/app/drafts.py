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
    allowed = {"source_event_uuid", "selected_attribute_uuids", "include_tags", "include_attack", "recipients", "previous"}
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
