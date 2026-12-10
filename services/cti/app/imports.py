"""Écriture dans MISP d'un contenu reçu et déjà vérifié (SCRUM-43 / US-032).

`POST /internal/cti/misp-imports` (writeMispImport, service:sharing uniquement). Le service de partage n'appelle
cette route qu'avec le clair d'une réception `verified` (US-031) ; elle ne télécharge ni ne revérifie rien.

- L'UUID de l'événement local est **déterminé** par (organisation locale, producteur, publication, version) : une
  seconde demande, ou une reprise après une panne d'écriture, retrouve le même événement au lieu d'en créer un
  autre (`already_imported: true`). MISP refuse de toute façon un UUID déjà présent.
- L'événement conserve le snapshot autorisé (info, date, niveau, analyse, étiquettes, attributs) et ajoute la
  provenance en étiquettes `ztc:*` : organisation source, publication, version, empreinte, restrictions d'origine.
- Diffusion locale par défaut : événement `distribution 0` (organisation seule), attributs hérités, non publié.
"""
from __future__ import annotations

import re
import uuid

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
SHA256 = BYTES32
UUID_ANY = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAMESPACE = uuid.UUID("6b0f3c55-2d8e-4c4a-9a51-4a8f0d0c7e21")  # espace de noms des imports ZeroTrustChain
EVENT_KEYS = ("info", "date", "threat_level_id", "analysis")
ATTRIBUTE_KEYS = ("type", "category", "value", "to_ids", "comment")


class ImportInvalid(ValueError):
    def __init__(self, pointer: str, message: str):
        super().__init__(message)
        self.errors = [{"pointer": pointer, "message": message}]


def import_event_uuid(local_org_id: str, producer: str, publication_id: str, version: int) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{local_org_id}|{producer}|{publication_id}|{version}"))


def parse_import(payload: object) -> dict:
    keys = set(payload) if isinstance(payload, dict) else set()
    if not {"plaintext", "previous_misp_event_uuid"} <= keys <= {"plaintext", "previous_misp_event_uuid",
                                                                 "ciphertext_sha256"}:
        raise ImportInvalid("", "Champs attendus : plaintext, previous_misp_event_uuid (ciphertext_sha256 facultatif).")
    clear, previous = payload["plaintext"], payload["previous_misp_event_uuid"]
    digest = payload.get("ciphertext_sha256")
    if previous is not None and (not isinstance(previous, str) or not UUID_ANY.fullmatch(previous)):
        raise ImportInvalid("/previous_misp_event_uuid", "UUID ou null attendu")
    if digest is not None and (not isinstance(digest, str) or not SHA256.fullmatch(digest)):
        raise ImportInvalid("/ciphertext_sha256", "0x + 64 hexadécimaux attendus")
    if not isinstance(clear, dict) or clear.get("schema") != "cti-share/plaintext/v1":
        raise ImportInvalid("/plaintext/schema", "cti-share/plaintext/v1 attendu")
    for name in ("publication_id", "producer_org_id"):
        if not isinstance(clear.get(name), str) or not BYTES32.fullmatch(clear[name]):
            raise ImportInvalid(f"/plaintext/{name}", "bytes32 attendu")
    version = clear.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 65535:
        raise ImportInvalid("/plaintext/version", "1 à 65535")
    content = clear.get("content")
    event = content.get("Event") if isinstance(content, dict) else None
    if not isinstance(event, dict) or not isinstance(event.get("info"), str) or not event["info"].strip():
        raise ImportInvalid("/plaintext/content/Event", "événement filtré attendu")
    attributes = event.get("Attribute") or []
    if not isinstance(attributes, list) or not all(
            isinstance(a, dict) and isinstance(a.get("type"), str) and isinstance(a.get("value"), str) for a in attributes):
        raise ImportInvalid("/plaintext/content/Event/Attribute", "attributs invalides")
    return {"plaintext": clear, "previous": previous, "ciphertext_sha256": digest}


def _tag(name: str, value: str) -> dict:
    return {"name": f'{name}="{value}"'}


def to_import_event(request: dict, local_org_id: str) -> tuple[str, dict]:
    clear = request["plaintext"]
    content, event = clear["content"], clear["content"]["Event"]
    producer, pub, version = clear["producer_org_id"], clear["publication_id"], clear["version"]
    event_uuid = import_event_uuid(local_org_id, producer, pub, version)
    restrictions = content.get("restrictions") if isinstance(content.get("restrictions"), dict) else {}
    tags = [{"name": t["name"]} for t in event.get("Tag") or [] if isinstance(t, dict) and isinstance(t.get("name"), str)]
    tags += [_tag("ztc:source-org", producer), _tag("ztc:publication", pub), _tag("ztc:version", str(version))]
    if request["ciphertext_sha256"]:
        tags.append(_tag("ztc:ciphertext-sha256", request["ciphertext_sha256"]))
    for key in ("tlp", "misp_distribution"):
        if isinstance(restrictions.get(key), str):
            tags.append(_tag(f"ztc:source-{key.replace('_', '-')}", restrictions[key]))
    if request["previous"]:
        tags.append(_tag("ztc:previous-event", request["previous"]))
    attributes = []
    for item in event.get("Attribute") or []:
        attribute = {k: item[k] for k in ATTRIBUTE_KEYS if k in item}
        source = item.get("uuid")
        # UUID local déterministe : jamais celui du MISP producteur, stable d'une reprise à l'autre.
        attribute["uuid"] = str(uuid.uuid5(uuid.UUID(event_uuid), str(source or len(attributes))))
        attribute["distribution"] = "5"
        attributes.append(attribute)
    body = {"uuid": event_uuid, **{k: event[k] for k in EVENT_KEYS if k in event},
            "distribution": "0", "published": False, "Tag": tags, "Attribute": attributes}
    return event_uuid, body
