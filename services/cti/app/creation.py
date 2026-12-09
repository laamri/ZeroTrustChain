"""Création d'un événement local (US-019) : validation complète avant tout appel à MISP.

Toutes les erreurs sont collectées et renvoyées ensemble (champ + message) : rien n'est créé tant
qu'un champ obligatoire manque ou qu'un IOC est mal formé. La validation est syntaxique uniquement :
elle n'atteste pas qu'un indicateur est malveillant.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

MAX_ATTRIBUTES = 500
MAX_VALUE = 2048
MAX_COMMENT = 1024
MAX_DESCRIPTION = 4000
MAX_SOURCE = 512

# Types d'IOC acceptés : profil restreint du contrat (filtered-event.schema.json) + sha512.
IOC_TYPES = (
    "ip-src", "ip-dst", "domain", "hostname", "url", "md5", "sha1", "sha256", "sha512",
    "email-src", "filename", "user-agent", "AS", "text",
)
# Catégorie MISP par défaut de chaque type (describeTypes de MISP).
DEFAULT_CATEGORY = {
    "ip-src": "Network activity", "ip-dst": "Network activity", "domain": "Network activity",
    "hostname": "Network activity", "url": "Network activity", "user-agent": "Network activity",
    "AS": "Network activity", "md5": "Payload delivery", "sha1": "Payload delivery",
    "sha256": "Payload delivery", "sha512": "Payload delivery", "filename": "Payload delivery",
    "email-src": "Payload delivery", "text": "Other",
}
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
THREAT_LEVELS = {"1", "2", "3", "4"}
ANALYSES = {"0", "1", "2"}
HEX = re.compile(r"^[0-9a-fA-F]+$")
LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$")
AS_NUMBER = re.compile(r"^(AS)?([0-9]{1,10})$", re.I)
IDEMPOTENCY_KEY = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
# Espace de noms fixe : l'UUID de l'événement dérive de (organisation, clé d'idempotence).
EVENT_NAMESPACE = uuid.UUID("6f6a1c1e-9c55-4b52-8d0b-3c4f0e2a7a19")


class CreationInvalid(ValueError):
    def __init__(self, errors: list[dict[str, str]]):
        super().__init__("; ".join(f"{e['pointer']}: {e['message']}" for e in errors))
        self.errors = errors


@dataclass(frozen=True)
class NewAttribute:
    type: str
    value: str
    category: str
    to_ids: bool
    comment: str | None


@dataclass(frozen=True)
class NewEvent:
    info: str
    date: str
    threat_level_id: str
    analysis: str
    description: str | None
    source: str | None
    attributes: tuple[NewAttribute, ...]

    def fingerprint(self) -> str:
        """Empreinte canonique du contenu demandé (détection d'une clé réutilisée avec un autre corps)."""
        body = {
            "info": self.info, "date": self.date, "threat_level_id": self.threat_level_id, "analysis": self.analysis,
            "description": self.description, "source": self.source,
            "attributes": [[a.type, a.value, a.category, a.to_ids, a.comment] for a in self.attributes],
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def event_uuid_for(org_id: str, idempotency_key: str) -> str:
    return str(uuid.uuid5(EVENT_NAMESPACE, f"{org_id}:{idempotency_key}"))


# --------------------------------------------------------------------------- validateurs

def _is_domain(value: str) -> bool:
    name = value.rstrip(".")
    if len(name) > 253 or "." not in name:
        return False
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = ascii_name.split(".")
    return all(LABEL.fullmatch(label) for label in labels) and not labels[-1].isdigit()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https", "ftp"} or not host or any(c.isspace() for c in value):
        return False
    return _is_ip(host) or _is_domain(host)


def ioc_error(kind: str, value: str) -> str | None:
    """Message d'erreur si `value` n'est pas un IOC syntaxiquement valide du type `kind`."""
    if kind in ("ip-src", "ip-dst"):
        return None if _is_ip(value) else "adresse IP invalide"
    if kind in ("domain", "hostname"):
        return None if _is_domain(value) else "nom de domaine invalide"
    if kind == "url":
        return None if _is_url(value) else "URL invalide (http, https ou ftp avec un hôte valide)"
    if kind in HASH_LENGTHS:
        ok = len(value) == HASH_LENGTHS[kind] and HEX.fullmatch(value)
        return None if ok else f"empreinte {kind} invalide ({HASH_LENGTHS[kind]} caractères hexadécimaux)"
    if kind == "email-src":
        return None if EMAIL.fullmatch(value) else "adresse e-mail invalide"
    if kind == "AS":
        match = AS_NUMBER.fullmatch(value)
        return None if match and int(match.group(2)) <= 4_294_967_295 else "numéro d'AS invalide (ex. AS64500)"
    if kind == "filename":
        return None if "/" not in value and "\\" not in value and "\x00" not in value else "nom de fichier invalide"
    if kind in ("user-agent", "text"):
        return None
    return "type d'IOC non pris en charge"


def _text(raw: dict, name: str, errors: list, *, required: bool, maximum: int) -> str | None:
    value = raw.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            errors.append({"pointer": f"/{name}", "message": "champ obligatoire"})
        return None
    if not isinstance(value, str):
        errors.append({"pointer": f"/{name}", "message": "texte attendu"})
        return None
    value = value.strip()
    if len(value) > maximum:
        errors.append({"pointer": f"/{name}", "message": f"{maximum} caractères au plus"})
    if any(ord(c) < 32 and c not in "\n\t" for c in value):
        errors.append({"pointer": f"/{name}", "message": "caractère de contrôle interdit"})
    return value


def parse_new_event(raw: object, *, today: date | None = None) -> NewEvent:
    if not isinstance(raw, dict):
        raise CreationInvalid([{"pointer": "", "message": "objet JSON attendu"}])
    errors: list[dict[str, str]] = []
    allowed = {"info", "date", "threat_level_id", "analysis", "description", "source", "attributes"}
    for extra in sorted(set(raw) - allowed):
        errors.append({"pointer": f"/{extra}", "message": "champ inconnu"})

    info = _text(raw, "info", errors, required=True, maximum=512)
    description = _text(raw, "description", errors, required=False, maximum=MAX_DESCRIPTION)
    source = _text(raw, "source", errors, required=False, maximum=MAX_SOURCE)

    day = raw.get("date")
    if not day:
        errors.append({"pointer": "/date", "message": "champ obligatoire"})
    else:
        try:
            parsed = date.fromisoformat(str(day))
            if parsed > (today or date.today()):
                errors.append({"pointer": "/date", "message": "date future"})
            day = parsed.isoformat()
        except ValueError:
            errors.append({"pointer": "/date", "message": "date AAAA-MM-JJ attendue"})

    threat = str(raw.get("threat_level_id", "4"))
    if threat not in THREAT_LEVELS:
        errors.append({"pointer": "/threat_level_id", "message": "valeur 1 à 4 attendue"})
    analysis = str(raw.get("analysis", "0"))
    if analysis not in ANALYSES:
        errors.append({"pointer": "/analysis", "message": "valeur 0 à 2 attendue"})

    attributes: list[NewAttribute] = []
    items = raw.get("attributes")
    if not isinstance(items, list) or not items:
        errors.append({"pointer": "/attributes", "message": "au moins un IOC est obligatoire"})
        items = []
    elif len(items) > MAX_ATTRIBUTES:
        errors.append({"pointer": "/attributes", "message": f"{MAX_ATTRIBUTES} IOC au plus"})
        items = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(items):
        where = f"/attributes/{index}"
        if not isinstance(item, dict):
            errors.append({"pointer": where, "message": "objet attendu"})
            continue
        for extra in sorted(set(item) - {"type", "value", "category", "to_ids", "comment"}):
            errors.append({"pointer": f"{where}/{extra}", "message": "champ inconnu"})
        kind = item.get("type")
        value = item.get("value")
        if kind not in IOC_TYPES:
            errors.append({"pointer": f"{where}/type", "message": "type d'IOC non pris en charge"})
            continue
        if not isinstance(value, str) or not value.strip():
            errors.append({"pointer": f"{where}/value", "message": "valeur obligatoire"})
            continue
        value = value.strip()
        if kind in HASH_LENGTHS:
            value = value.lower()
        if len(value) > MAX_VALUE:
            errors.append({"pointer": f"{where}/value", "message": f"{MAX_VALUE} caractères au plus"})
            continue
        if (problem := ioc_error(kind, value)) is not None:
            errors.append({"pointer": f"{where}/value", "message": problem})
            continue
        if (kind, value) in seen:
            errors.append({"pointer": f"{where}/value", "message": "IOC en double dans l'événement"})
            continue
        seen.add((kind, value))
        comment = item.get("comment")
        if comment is not None and (not isinstance(comment, str) or len(comment) > MAX_COMMENT):
            errors.append({"pointer": f"{where}/comment", "message": f"texte de {MAX_COMMENT} caractères au plus"})
            continue
        to_ids = item.get("to_ids", kind != "text")
        if not isinstance(to_ids, bool):
            errors.append({"pointer": f"{where}/to_ids", "message": "booléen attendu"})
            continue
        category = item.get("category") or DEFAULT_CATEGORY[kind]
        if not isinstance(category, str) or len(category) > 64:
            errors.append({"pointer": f"{where}/category", "message": "catégorie invalide"})
            continue
        attributes.append(NewAttribute(kind, value, category, to_ids, (comment or "").strip() or None))

    if errors:
        raise CreationInvalid(errors[:50])
    return NewEvent(info, day, threat, analysis, description, source, tuple(attributes))


def to_misp_event(new: NewEvent, event_uuid: str) -> dict:
    """Événement MISP JSON local : diffusion 0 (organisation seule), attributs hérités (5)."""
    attributes = [
        {"type": a.type, "category": a.category, "value": a.value, "to_ids": a.to_ids, "distribution": "5",
         **({"comment": a.comment} if a.comment else {})}
        for a in new.attributes
    ]
    # Contexte saisi par l'analyste : attributs non détectables, jamais exportés vers un IDS.
    if new.description:
        attributes.append({"type": "comment", "category": "Other", "value": new.description, "to_ids": False,
                           "distribution": "5", "comment": "description"})
    if new.source:
        attributes.append({"type": "text", "category": "External analysis", "value": new.source, "to_ids": False,
                           "distribution": "5", "comment": "source"})
    return {
        "uuid": event_uuid,
        "info": new.info,
        "date": new.date,
        "threat_level_id": new.threat_level_id,
        "analysis": new.analysis,
        "distribution": "0",
        "published": False,
        "Attribute": attributes,
    }
