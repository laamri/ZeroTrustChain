"""Vue partageable d'un événement (US-021, ADR-001 D3/D4) : profil `cti-share/filtered-event/v1`.

Le service CTI est le seul à lire MISP : c'est donc lui qui décide si une sélection est partageable.
La plateforme ne peut que restreindre la diffusion d'origine, jamais l'élargir :

- événement en distribution 0 (organisation seule) ou 4 (groupe de partage, membres non vérifiables ici),
  sans TLP ou en TLP:RED : refusé ;
- attribut en distribution 0 ou 4 : refusé ;
- événement reçu d'une autre organisation (`Orgc` différent de `Org`) : republication seulement s'il
  circule déjà au-delà de la communauté (distribution 2 ou 3) en TLP:CLEAR ou TLP:GREEN ;
- seuls les attributs explicitement choisis sont copiés, avec uuid, type, catégorie, valeur, to_ids et
  dates. Les commentaires, objets, galeries, étiquettes internes et notes d'analyste `ztc:*` sont retirés.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.enrichment import MARK, context_of
from app.events import _event_body, _tag_names, detail, tlp_of

PROFILE = "cti-share/filtered-event/v1"
PROFILE_TYPES = {
    "ip-src", "ip-dst", "domain", "hostname", "url", "md5", "sha1", "sha256", "email-src", "filename",
    "user-agent", "AS", "text",
}
SHARED_DISTRIBUTIONS = {"1", "2", "3"}
ATTRIBUTE_DISTRIBUTIONS = {"1", "2", "3", "5"}
RECEIVED_DISTRIBUTIONS = {"2", "3"}
RECEIVED_TLP = {"clear", "green"}
# Espaces d'étiquettes descriptives transmissibles ; toute autre étiquette (interne, workflow…) est retirée.
SHAREABLE_TAG_PREFIXES = ("tlp:", "misp-galaxy:mitre-attack-pattern=", "estimative-language:", "admiralty-scale:",
                          "kill-chain:", "type:")
MAX_SELECTION = 5000
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class FilterRefused(Exception):
    def __init__(self, code: str, detail: str, errors: list[dict[str, str]] | None = None):
        super().__init__(detail)
        self.code, self.detail, self.errors = code, detail, errors


def parse_request(raw: object) -> tuple[str, list[str], bool, bool]:
    if not isinstance(raw, dict):
        raise FilterRefused("VALIDATION_FAILED", "Objet JSON attendu.")
    errors = [{"pointer": f"/{k}", "message": "champ inconnu"}
              for k in sorted(set(raw) - {"source_event_uuid", "selected_attribute_uuids", "include_tags", "include_attack"})]
    event_uuid = str(raw.get("source_event_uuid", "")).lower()
    if not UUID.fullmatch(event_uuid):
        errors.append({"pointer": "/source_event_uuid", "message": "UUID attendu"})
    selected = raw.get("selected_attribute_uuids")
    if not isinstance(selected, list) or not selected or len(selected) > MAX_SELECTION:
        errors.append({"pointer": "/selected_attribute_uuids", "message": f"1 à {MAX_SELECTION} attributs"})
        selected = []
    cleaned: list[str] = []
    for i, value in enumerate(selected):
        value = str(value).lower()
        if not UUID.fullmatch(value):
            errors.append({"pointer": f"/selected_attribute_uuids/{i}", "message": "UUID attendu"})
        elif value in cleaned:
            errors.append({"pointer": f"/selected_attribute_uuids/{i}", "message": "attribut en double"})
        else:
            cleaned.append(value)
    flags = []
    for name in ("include_tags", "include_attack"):
        value = raw.get(name, True)
        if not isinstance(value, bool):
            errors.append({"pointer": f"/{name}", "message": "booléen attendu"})
        flags.append(value is True)
    if errors:
        raise FilterRefused("VALIDATION_FAILED", "Sélection invalide.", errors[:50])
    return event_uuid, cleaned, flags[0], flags[1]


def _timestamp(value: Any) -> str | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _org(value: Any) -> str | None:
    return value.get("name") if isinstance(value, dict) else None


def build_filtered_event(raw: dict, selected: list[str], *, include_tags: bool, include_attack: bool) -> dict:
    event = _event_body(raw)
    tags = _tag_names(event)
    tlp = tlp_of(tags)
    distribution = str(event.get("distribution")) if event.get("distribution") is not None else None
    received = _org(event.get("Orgc")) != _org(event.get("Org"))

    if distribution == "0":
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Événement en diffusion « Organisation seulement » : "
                            "modifiez sa diffusion dans MISP avant de le partager.")
    if distribution == "4":
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Événement limité à un groupe de partage MISP : "
                            "ses membres ne peuvent pas être vérifiés par la plateforme.")
    if distribution not in SHARED_DISTRIBUTIONS:
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Diffusion MISP inconnue : partage refusé.")
    if tlp is None:
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Événement sans TLP : ajoutez une étiquette TLP dans MISP.")
    if tlp == "red":
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Événement TLP:RED : il ne se partage pas.")
    if received and (distribution not in RECEIVED_DISTRIBUTIONS or tlp not in RECEIVED_TLP):
        raise FilterRefused("DISTRIBUTION_VIOLATION", "Événement reçu d'une autre organisation : ses restrictions "
                            "d'origine interdisent de le republier à d'autres destinataires.")

    view = detail(raw)
    by_uuid = {a["uuid"].lower(): (a, raw_a) for a, raw_a in zip(view["attributes"], _raw_attributes(event))}
    errors: list[dict[str, str]] = []
    attributes: list[dict] = []
    for i, wanted in enumerate(selected):
        pointer = f"/selected_attribute_uuids/{i}"
        found = by_uuid.get(wanted)
        if found is None:
            errors.append({"pointer": pointer, "message": "attribut absent de cet événement"})
            continue
        attribute, raw_attribute = found
        if (attribute["comment"] or "").startswith(MARK):
            errors.append({"pointer": pointer, "message": "note d'analyste interne : non partageable"})
            continue
        if attribute["type"] not in PROFILE_TYPES:
            errors.append({"pointer": pointer, "message": f"type {attribute['type']} hors du format partagé"})
            continue
        attr_distribution = str(raw_attribute.get("distribution", "5"))
        if attr_distribution not in ATTRIBUTE_DISTRIBUTIONS:
            errors.append({"pointer": pointer, "message": "attribut en diffusion restreinte : non partageable"})
            continue
        if not attribute["value"] or len(attribute["value"]) > 2048:
            errors.append({"pointer": pointer, "message": "valeur hors limites"})
            continue
        item = {"uuid": attribute["uuid"].lower(), "type": attribute["type"],
                "category": (attribute["category"] or "Other")[:64], "value": attribute["value"],
                "to_ids": attribute["to_ids"]}
        for name in ("first_seen", "last_seen"):
            if (stamp := _timestamp(attribute.get(name))) is not None:
                item[name] = stamp
        attributes.append(item)
    if errors:
        code = "DISTRIBUTION_VIOLATION" if any("diffusion" in e["message"] or "interne" in e["message"]
                                               for e in errors) else "VALIDATION_FAILED"
        raise FilterRefused(code, "Sélection refusée : aucun brouillon n'a été préparé.", errors[:50])

    threat = str(event.get("threat_level_id", "4"))
    analysis = str(event.get("analysis", "0"))
    filtered: dict[str, Any] = {
        "profile": PROFILE,
        "source_event_uuid": event["uuid"].lower(),
        "restrictions": {"tlp": tlp, "misp_distribution": distribution},
        "Event": {
            "uuid": event["uuid"].lower(),
            "info": str(event["info"])[:512],
            "date": str(event["date"])[:10],
            "threat_level_id": threat if threat in {"1", "2", "3", "4"} else "4",
            "analysis": analysis if analysis in {"0", "1", "2"} else "0",
            "Attribute": attributes,
        },
    }
    if include_tags:
        kept = sorted({t for t in tags if t.lower().startswith(SHAREABLE_TAG_PREFIXES) and len(t) <= 255})
        filtered["Event"]["Tag"] = [{"name": t} for t in kept][:100]
    if include_attack:
        techniques = [t["id"] for t in context_of(view["attributes"])["techniques"]]
        filtered["attack_techniques"] = list(dict.fromkeys(techniques))[:50]
    return filtered


def _raw_attributes(event: dict) -> list[dict]:
    """Attributs bruts dans le même ordre que events.detail (attributs puis objets)."""
    out = [a for a in event.get("Attribute") or [] if isinstance(a, dict) and isinstance(a.get("uuid"), str)
           and isinstance(a.get("type"), str)]
    for obj in event.get("Object") or []:
        if isinstance(obj, dict):
            out += [a for a in obj.get("Attribute") or [] if isinstance(a, dict) and isinstance(a.get("uuid"), str)
                    and isinstance(a.get("type"), str)]
    return out
