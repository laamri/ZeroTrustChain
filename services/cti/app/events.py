"""Consultation des événements du MISP local (US-018).

Filtres validés, curseur opaque lié aux filtres et projection des réponses MISP en vues
liste/détail. Aucun appel réseau ici : l'accès à MISP passe uniquement par l'adaptateur.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

DEFAULT_LIMIT = 25
MAX_LIMIT = 100
MAX_PAGE = 10_000
MAX_QUERY_LENGTH = 128
MAX_DETAIL_ATTRIBUTES = 5000

# Types d'IOC filtrables : profil restreint de filtered-event.schema.json, plus sha512 présent
# dans le corpus synthétique (US-004).
IOC_TYPES = (
    "ip-src", "ip-dst", "domain", "hostname", "url", "md5", "sha1", "sha256", "sha512",
    "email-src", "filename", "user-agent", "AS", "text",
)
UUID_PATTERN = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TLP_VALUES = {"clear", "green", "amber", "amber+strict", "red"}
TLP_ALIASES = {"white": "clear"}
DISTRIBUTIONS = {"0", "1", "2", "3", "4", "5"}
# Mêmes règles que la préparation filtrée : distribution 0, TLP:RED ou TLP absent ne se partagent pas.
# US-021 : le groupe de partage (4) n'est pas partageable, ses membres ne sont pas vérifiables ici.
SHAREABLE_DISTRIBUTIONS = {"1", "2", "3"}
SHAREABLE_TLP = {"clear", "green", "amber", "amber+strict"}


class EventQueryError(ValueError):
    """Filtre ou curseur invalide (message sûr, affichable)."""


class EventShapeError(ValueError):
    """Réponse MISP ne correspondant pas au format attendu."""


@dataclass(frozen=True)
class EventFilters:
    uuid: str | None = None
    info: str | None = None
    date_from: date | None = None
    date_to: date | None = None
    ioc_type: str | None = None

    def fingerprint(self) -> str:
        canonical = json.dumps(
            [self.uuid, self.info, self.date_from and self.date_from.isoformat(),
             self.date_to and self.date_to.isoformat(), self.ioc_type],
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class EventPageRequest:
    filters: EventFilters
    page: int
    limit: int


def _parse_date(value: str | None, name: str) -> date | None:
    if value is None or value == "":
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise EventQueryError(f"{name} doit être une date AAAA-MM-JJ.") from None


def parse_filters(q: str | None, date_from: str | None, date_to: str | None, ioc_type: str | None) -> EventFilters:
    """Un identifiant (UUID) filtre exactement ; tout autre texte cherche dans le titre."""
    uuid = info = None
    text = (q or "").strip()
    if len(text) > MAX_QUERY_LENGTH:
        raise EventQueryError(f"La recherche est limitée à {MAX_QUERY_LENGTH} caractères.")
    if any(ord(char) < 32 for char in text):
        raise EventQueryError("La recherche contient un caractère interdit.")
    if UUID_PATTERN.fullmatch(text):
        uuid = text.lower()
    elif text:
        info = text
    start = _parse_date(date_from, "date_from")
    end = _parse_date(date_to, "date_to")
    if start and end and start > end:
        raise EventQueryError("date_from doit précéder date_to.")
    if ioc_type is not None and ioc_type != "" and ioc_type not in IOC_TYPES:
        raise EventQueryError("Type d'IOC non pris en charge.")
    return EventFilters(uuid=uuid, info=info, date_from=start, date_to=end, ioc_type=ioc_type or None)


def encode_cursor(filters: EventFilters, page: int, limit: int) -> str:
    raw = json.dumps({"v": 1, "p": page, "l": limit, "f": filters.fingerprint()}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("ascii")).decode("ascii").rstrip("=")


def page_request(filters: EventFilters, limit: int, cursor: str | None) -> EventPageRequest:
    """Le curseur n'est valable qu'avec les filtres et la taille de page qui l'ont produit."""
    if not 1 <= limit <= MAX_LIMIT:
        raise EventQueryError(f"limit doit être compris entre 1 et {MAX_LIMIT}.")
    if not cursor:
        return EventPageRequest(filters=filters, page=1, limit=limit)
    if len(cursor) > 256:
        raise EventQueryError("Curseur invalide.")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, UnicodeError, binascii.Error):
        raise EventQueryError("Curseur invalide.") from None
    if (
        not isinstance(data, dict)
        or data.get("v") != 1
        or not isinstance(data.get("p"), int)
        or isinstance(data.get("p"), bool)
        or not 2 <= data["p"] <= MAX_PAGE
    ):
        raise EventQueryError("Curseur invalide.")
    if data.get("l") != limit or data.get("f") != filters.fingerprint():
        raise EventQueryError("Le curseur ne correspond pas aux filtres ou à la taille de page demandés.")
    return EventPageRequest(filters=filters, page=data["p"], limit=limit)


# --------------------------------------------------------------------------- projections

def _event_body(raw: Any) -> dict:
    event = raw.get("Event") if isinstance(raw, dict) else None
    if not isinstance(event, dict):
        raise EventShapeError("Événement MISP sans objet Event.")
    for key in ("uuid", "info", "date"):
        if not isinstance(event.get(key), str) or not event[key]:
            raise EventShapeError(f"Événement MISP sans champ {key}.")
    return event


def _tag_names(event: dict) -> list[str]:
    tags = event.get("Tag") or []
    if not isinstance(tags, list):
        return []
    return [tag["name"] for tag in tags if isinstance(tag, dict) and isinstance(tag.get("name"), str)]


def tlp_of(tag_names: list[str]) -> str | None:
    """Le TLP le plus restrictif l'emporte si plusieurs étiquettes sont présentes."""
    order = ["clear", "green", "amber", "amber+strict", "red"]
    found = None
    for name in tag_names:
        lowered = name.strip().lower()
        if not lowered.startswith("tlp:"):
            continue
        value = TLP_ALIASES.get(lowered[4:], lowered[4:])
        if value in TLP_VALUES and (found is None or order.index(value) > order.index(found)):
            found = value
    return found


def _distribution(value: Any) -> str | None:
    text = str(value) if value is not None else None
    return text if text in DISTRIBUTIONS else None


def _restrictions(event: dict, tags: list[str]) -> dict:
    tlp = tlp_of(tags)
    distribution = _distribution(event.get("distribution"))
    sharing_group = event.get("SharingGroup")
    return {
        "tlp": tlp,
        "distribution": distribution,
        "sharing_group": sharing_group.get("name") if isinstance(sharing_group, dict) else None,
        "shareable": distribution in SHAREABLE_DISTRIBUTIONS and tlp in SHAREABLE_TLP,
    }


def _org_name(value: Any) -> str | None:
    return value.get("name") if isinstance(value, dict) and isinstance(value.get("name"), str) else None


def _attribute_count(event: dict) -> int | None:
    raw = event.get("attribute_count")
    try:
        return int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


def summarize(raw: Any) -> dict:
    event = _event_body(raw)
    tags = _tag_names(event)
    restrictions = _restrictions(event, tags)
    item = {
        "uuid": event["uuid"],
        "info": event["info"],
        "date": event["date"],
        "tlp": restrictions["tlp"],
        "distribution": restrictions["distribution"],
        "shareable": restrictions["shareable"],
        "published": bool(event.get("published", False)),
        "source": _org_name(event.get("Orgc")),
        "attribute_count": _attribute_count(event),
    }
    return item


def _attribute(raw: Any, object_name: str | None) -> dict | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("uuid"), str) or not isinstance(raw.get("type"), str):
        return None
    tags = _tag_names(raw)
    return {
        "uuid": raw["uuid"],
        "type": raw["type"],
        "category": raw.get("category") if isinstance(raw.get("category"), str) else None,
        "value": str(raw.get("value", "")),
        "to_ids": bool(raw.get("to_ids", False)),
        "comment": raw.get("comment") or None,
        "distribution": _distribution(raw.get("distribution")),
        "first_seen": raw.get("first_seen") or None,
        "last_seen": raw.get("last_seen") or None,
        "object": object_name,
        "tags": tags,
    }


def detail(raw: Any) -> dict:
    event = _event_body(raw)
    tags = _tag_names(event)
    attributes: list[dict] = []
    for attr in event.get("Attribute") or []:
        if (item := _attribute(attr, None)) is not None:
            attributes.append(item)
    for obj in event.get("Object") or []:
        if not isinstance(obj, dict):
            continue
        name = obj.get("name") if isinstance(obj.get("name"), str) else "objet"
        for attr in obj.get("Attribute") or []:
            if (item := _attribute(attr, name)) is not None:
                attributes.append(item)
    total = len(attributes)
    return {
        "uuid": event["uuid"],
        "info": event["info"],
        "date": event["date"],
        "threat_level_id": str(event.get("threat_level_id")) if event.get("threat_level_id") is not None else None,
        "analysis": str(event.get("analysis")) if event.get("analysis") is not None else None,
        "published": bool(event.get("published", False)),
        "source": {"creator_org": _org_name(event.get("Orgc")), "owner_org": _org_name(event.get("Org"))},
        "restrictions": _restrictions(event, tags),
        "tags": tags,
        "attribute_count": total,
        "attributes_truncated": total > MAX_DETAIL_ATTRIBUTES,
        "attributes": attributes[:MAX_DETAIL_ATTRIBUTES],
    }
