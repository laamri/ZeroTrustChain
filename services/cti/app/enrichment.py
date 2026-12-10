"""Enrichissement d'un événement local (US-034) : observations, confiance justifiée, références, ATT&CK.

Chaque élément devient un attribut MISP non détectable (to_ids faux, diffusion héritée 5) marqué par un
commentaire `ztc:...`. On n'ajoute que des attributs : la diffusion, le TLP et l'historique MISP de
l'événement ne sont jamais modifiés. Une technique ATT&CK doit appartenir au jeu figé référencé et être
justifiée ; aucune association automatique n'est faite.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

ATTACK_FILE = Path(__file__).parent / "data" / "attack-enterprise-subset.json"
CONFIDENCE_LEVELS = ("faible", "moderee", "elevee")
MARK = "ztc:"
MAX_OBSERVATIONS = 20
MAX_REFERENCES = 10
MAX_TECHNIQUES = 10
MIN_JUSTIFICATION = 10
ENRICH_NAMESPACE = uuid.UUID("2b0c8f61-0a4f-4d1c-9a0e-6e3f6a3c5d71")


class EnrichmentInvalid(ValueError):
    def __init__(self, errors: list[dict[str, str]]):
        super().__init__("; ".join(f"{e['pointer']}: {e['message']}" for e in errors))
        self.errors = errors


@dataclass(frozen=True)
class AttackSet:
    dataset: str
    version: str
    revision: int
    techniques: dict[str, str]

    @property
    def label(self) -> str:
        return f"{self.dataset} v{self.version} r{self.revision}"


@lru_cache(maxsize=1)
def attack_set() -> AttackSet:
    raw = json.loads(ATTACK_FILE.read_text(encoding="utf-8"))
    return AttackSet(raw["dataset"], raw["version"], int(raw["revision"]), dict(raw["techniques"]))


def _text(value, pointer, errors, *, minimum=1, maximum=2000):
    if not isinstance(value, str) or len(value.strip()) < minimum:
        errors.append({"pointer": pointer, "message": "obligatoire" if minimum <= 1 else f"{minimum} caractères au moins"})
        return None
    value = value.strip()
    if len(value) > maximum:
        errors.append({"pointer": pointer, "message": f"{maximum} caractères au plus"})
    elif any(ord(c) < 32 and c not in "\n\t" for c in value):
        errors.append({"pointer": pointer, "message": "caractère de contrôle interdit"})
    return value


def _list(raw, name, maximum, errors):
    value = raw.get(name, [])
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append({"pointer": f"/{name}", "message": "liste attendue"})
        return []
    if len(value) > maximum:
        errors.append({"pointer": f"/{name}", "message": f"{maximum} éléments au plus"})
        return []
    return value


def parse_enrichment(raw: object, *, today: date | None = None) -> list[dict]:
    """Valide le corps et renvoie les attributs MISP à ajouter, sans UUID (attribués par l'appelant)."""
    if not isinstance(raw, dict):
        raise EnrichmentInvalid([{"pointer": "", "message": "objet JSON attendu"}])
    errors: list[dict[str, str]] = []
    for extra in sorted(set(raw) - {"observations", "confidence", "references", "techniques"}):
        errors.append({"pointer": f"/{extra}", "message": "champ inconnu (la diffusion ne se modifie pas ici)"})
    attributes: list[dict] = []
    today = today or date.today()

    for i, item in enumerate(_list(raw, "observations", MAX_OBSERVATIONS, errors)):
        where = f"/observations/{i}"
        if not isinstance(item, dict) or set(item) - {"text", "observed_on"}:
            errors.append({"pointer": where, "message": "objet {text, observed_on} attendu"})
            continue
        text = _text(item.get("text"), f"{where}/text", errors)
        observed = item.get("observed_on")
        first_seen = None
        if observed is not None:
            try:
                day = date.fromisoformat(str(observed))
                if day > today:
                    errors.append({"pointer": f"{where}/observed_on", "message": "date future"})
                first_seen = f"{day.isoformat()}T00:00:00+00:00"
            except ValueError:
                errors.append({"pointer": f"{where}/observed_on", "message": "date AAAA-MM-JJ attendue"})
        if text:
            attribute = {"type": "comment", "category": "Other", "value": text, "comment": f"{MARK}observation"}
            if first_seen:
                attribute["first_seen"] = first_seen
            attributes.append(attribute)

    confidence = raw.get("confidence")
    if confidence is not None:
        if not isinstance(confidence, dict) or set(confidence) - {"level", "justification"}:
            errors.append({"pointer": "/confidence", "message": "objet {level, justification} attendu"})
        else:
            level = confidence.get("level")
            if level not in CONFIDENCE_LEVELS:
                errors.append({"pointer": "/confidence/level", "message": "faible, moderee ou elevee"})
            why = _text(confidence.get("justification"), "/confidence/justification", errors,
                        minimum=MIN_JUSTIFICATION, maximum=1000)
            if level in CONFIDENCE_LEVELS and why:
                attributes.append({"type": "comment", "category": "Other", "value": why,
                                   "comment": f"{MARK}confiance={level}"})

    seen_refs: set[str] = set()
    for i, ref in enumerate(_list(raw, "references", MAX_REFERENCES, errors)):
        where = f"/references/{i}"
        if not isinstance(ref, str) or len(ref) > 2048:
            errors.append({"pointer": where, "message": "URL attendue"})
            continue
        try:
            parts = urlsplit(ref.strip())
            valid = parts.scheme in ("http", "https") and bool(parts.hostname) and not any(c.isspace() for c in ref.strip())
        except ValueError:
            valid = False
        if not valid:
            errors.append({"pointer": where, "message": "URL http(s) invalide"})
        elif ref.strip() in seen_refs:
            errors.append({"pointer": where, "message": "référence en double"})
        else:
            seen_refs.add(ref.strip())
            attributes.append({"type": "link", "category": "External analysis", "value": ref.strip(),
                               "comment": f"{MARK}reference"})

    attack = attack_set()
    seen_tech: set[str] = set()
    for i, item in enumerate(_list(raw, "techniques", MAX_TECHNIQUES, errors)):
        where = f"/techniques/{i}"
        if not isinstance(item, dict) or set(item) - {"id", "justification"}:
            errors.append({"pointer": where, "message": "objet {id, justification} attendu"})
            continue
        tid = str(item.get("id", "")).strip().upper()
        if tid not in attack.techniques:
            errors.append({"pointer": f"{where}/id", "message": f"technique absente du jeu {attack.label}"})
        elif tid in seen_tech:
            errors.append({"pointer": f"{where}/id", "message": "technique en double"})
        why = _text(item.get("justification"), f"{where}/justification", errors, minimum=MIN_JUSTIFICATION, maximum=1000)
        if tid in attack.techniques and tid not in seen_tech and why:
            seen_tech.add(tid)
            attributes.append({"type": "text", "category": "External analysis",
                               "value": f"{tid} {attack.techniques[tid]} : {why}",
                               "comment": f"{MARK}attack={tid};{attack.dataset}@{attack.version}r{attack.revision}"})

    if not errors and not attributes:
        errors.append({"pointer": "", "message": "aucun élément à ajouter"})
    if errors:
        raise EnrichmentInvalid(errors[:50])
    for attribute in attributes:
        attribute.update({"to_ids": False, "distribution": "5"})
    return attributes


def fingerprint(attributes: list[dict]) -> str:
    return hashlib.sha256(json.dumps(attributes, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def assign_uuids(attributes: list[dict], org_id: str, key: str) -> list[dict]:
    """UUID déterministes : une reprise retrouve les attributs déjà ajoutés au lieu de les dupliquer."""
    return [{**a, "uuid": str(uuid.uuid5(ENRICH_NAMESPACE, f"{org_id}:{key}:{i}"))} for i, a in enumerate(attributes)]


def operation_id(org_id: str, key: str) -> str:
    return str(uuid.uuid5(ENRICH_NAMESPACE, f"{org_id}:{key}:operation"))


def editable(raw_event: dict) -> bool:
    """Seuls les événements créés par l'organisation propriétaire du MISP local sont enrichis."""
    event = raw_event.get("Event", raw_event)
    creator, owner = event.get("Orgc"), event.get("Org")
    names = [o.get("name") if isinstance(o, dict) else None for o in (creator, owner)]
    return names[0] is not None and names[0] == names[1]


def context_of(attributes: list[dict]) -> dict:
    """Vue structurée des enrichissements, depuis les attributs projetés par events.detail."""
    observations, references, techniques = [], [], []
    confidence = None
    attack = attack_set()
    for a in attributes:
        comment = a.get("comment") or ""
        if not comment.startswith(MARK):
            continue
        marker = comment[len(MARK):]
        if marker == "observation":
            observations.append({"text": a["value"], "observed_on": (a.get("first_seen") or "")[:10] or None})
        elif marker.startswith("confiance="):
            level = marker.split("=", 1)[1]
            if level in CONFIDENCE_LEVELS:
                confidence = {"level": level, "justification": a["value"]}  # la plus récente l'emporte
        elif marker == "reference":
            references.append(a["value"])
        elif marker.startswith("attack="):
            tid, _, version = marker.split("=", 1)[1].partition(";")
            justification = a["value"].split(" : ", 1)[1] if " : " in a["value"] else a["value"]
            techniques.append({"id": tid, "name": attack.techniques.get(tid), "dataset": version or None,
                               "justification": justification})
    return {"observations": observations, "confidence": confidence, "references": references,
            "techniques": techniques}
