#!/usr/bin/env python3
"""seed-misp : validation et chargement du corpus CTI synthétique (SCRUM-17 / US-004).

  python scripts/seed_misp.py validate
  python scripts/seed_misp.py seed --url https://localhost [--insecure] [--dry-run]

La clé API est lue dans la variable d'environnement MISP_API_KEY (jamais en argument,
jamais affichée). Le chargement :
  - ne lit que les fixtures « valid/ » listées dans le manifeste, après validation ;
  - n'ajoute un événement que si son UUID est absent de MISP : un second chargement
    ne crée aucun doublon ;
  - ne modifie ni ne supprime jamais un événement existant.
Aucune dépendance hors bibliothèque standard.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = ROOT / "tests" / "fixtures" / "cti"
SYNTHETIC_TAG = 'zerotrustchain:synthetic="true"'
DOC_NETWORKS = [ipaddress.ip_network(n) for n in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
IP_TYPES = {"ip-src", "ip-dst"}
DOMAIN_TYPES = {"domain", "hostname"}
HEX = re.compile(r"^[0-9a-f]+$")


# --------------------------------------------------------------------------- validation

def _is_reserved_domain(name: str) -> bool:
    name = name.lower().rstrip(".")
    return name == "example" or name.endswith(".example")


def _check_ip(value: str, errors: set[str]) -> None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        errors.add("ip_invalide")
        return
    if not any(ip in net for net in DOC_NETWORKS):
        errors.add("ip_hors_documentation")


def _check_datetime(value: str, errors: set[str]) -> None:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        errors.add("date_invalide")


def validate_event(doc: dict) -> set[str]:
    """Retourne l'ensemble des codes d'erreur (vide si l'événement est valide)."""
    errors: set[str] = set()
    ev = doc.get("Event") if isinstance(doc, dict) else None
    if not isinstance(ev, dict):
        return {"format_invalide"}
    if not str(ev.get("uuid", "")).strip():
        errors.add("uuid_manquant")
    if not str(ev.get("info", "")).strip():
        errors.add("info_manquant")
    try:
        date.fromisoformat(str(ev.get("date", "")))
    except ValueError:
        errors.add("date_invalide")
    if SYNTHETIC_TAG not in {t.get("name") for t in ev.get("Tag", []) if isinstance(t, dict)}:
        errors.add("marqueur_synthetique_absent")
    attrs = ev.get("Attribute") or []
    if not attrs:
        errors.add("aucun_attribut")
    for a in attrs:
        typ, value = a.get("type", ""), str(a.get("value", ""))
        if typ in IP_TYPES:
            _check_ip(value, errors)
        elif typ in DOMAIN_TYPES:
            if not _is_reserved_domain(value):
                errors.add("domaine_non_reserve")
        elif typ == "domain|ip":
            dom, _, ip = value.partition("|")
            if not _is_reserved_domain(dom):
                errors.add("domaine_non_reserve")
            _check_ip(ip, errors)
        elif typ in ("url", "uri"):
            host = urllib.parse.urlsplit(value).hostname or ""
            if not _is_reserved_domain(host):
                errors.add("domaine_non_reserve")
        elif typ in ("email-src", "email-dst"):
            if not _is_reserved_domain(value.rpartition("@")[2]):
                errors.add("domaine_non_reserve")
        elif typ in HASH_LENGTHS:
            if len(value) != HASH_LENGTHS[typ] or not HEX.match(value.lower()):
                errors.add("empreinte_invalide")
        for key in ("first_seen", "last_seen"):
            if key in a:
                _check_datetime(a[key], errors)
    return errors


@dataclass
class Fixture:
    id: str
    path: Path
    entry: dict
    doc: dict = field(repr=False)

    @property
    def uuid(self) -> str:
        return self.doc.get("Event", {}).get("uuid", "")

    @property
    def valid_dir(self) -> bool:
        return self.path.parent.name == "valid"


def load_corpus(corpus: Path) -> tuple[dict, list[Fixture]]:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    fixtures = []
    for entry in manifest["fixtures"]:
        path = corpus / entry["fichier"]
        fixtures.append(Fixture(entry["id"], path, entry, json.loads(path.read_text(encoding="utf-8"))))
    return manifest, fixtures


def check_corpus(corpus: Path) -> list[str]:
    """Contrôles de cohérence du corpus et du manifeste ; retourne la liste des problèmes."""
    problems: list[str] = []
    manifest, fixtures = load_corpus(corpus)
    listed = {f.path.resolve() for f in fixtures}
    for d in ("valid", "invalid"):
        for p in sorted((corpus / d).glob("*.json")):
            if p.resolve() not in listed:
                problems.append(f"{p.relative_to(corpus)} absent du manifeste")
    uuids: dict[str, str] = {}
    orgs = set(manifest["organisations"])
    for f in fixtures:
        errs = validate_event(f.doc)
        expected = f.entry["resultat_attendu"]
        if expected == "rejete":
            if f.valid_dir:
                problems.append(f"{f.id} : fixture rejetée rangée dans valid/")
            if f.entry.get("erreur_attendue") not in errs:
                problems.append(f"{f.id} : erreur attendue {f.entry.get('erreur_attendue')} non détectée ({sorted(errs)})")
            continue
        if not f.valid_dir:
            problems.append(f"{f.id} : fixture valide hors de valid/")
        if errs:
            problems.append(f"{f.id} : invalide {sorted(errs)}")
        if f.uuid != f.entry.get("uuid"):
            problems.append(f"{f.id} : UUID du manifeste différent du fichier")
        if f.uuid in uuids:
            problems.append(f"{f.id} : UUID déjà utilisé par {uuids[f.uuid]}")
        uuids[f.uuid] = f.id
        r = f.entry.get("restrictions", {})
        if r.get("producteur") not in orgs or not set(r.get("autorises", []) + r.get("refuses", [])) <= orgs:
            problems.append(f"{f.id} : organisation inconnue dans les restrictions")
        if set(r.get("autorises", [])) & set(r.get("refuses", [])):
            problems.append(f"{f.id} : organisation à la fois autorisée et refusée")
        tlp = {t["name"] for t in f.doc["Event"].get("Tag", [])} & {f"tlp:{f.entry.get('tlp')}"}
        if not tlp:
            problems.append(f"{f.id} : tag TLP différent du manifeste")
    return problems


# --------------------------------------------------------------------------- MISP

class MispClient:
    def __init__(self, url: str, key: str, verify_tls: bool = True, timeout: float = 30):
        self.url = url.rstrip("/")
        self._key = key
        self.timeout = timeout
        self.ctx = None if verify_tls else ssl._create_unverified_context()  # noqa: S323 (MISP local auto-signé)

    def _post(self, path: str, payload: dict) -> dict:
        req = urllib.request.Request(
            self.url + path, data=json.dumps(payload).encode(), method="POST",
            headers={"Authorization": self._key, "Accept": "application/json",
                     "Content-Type": "application/json", "User-Agent": "ztc-seed-misp"})
        with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
            return json.loads(resp.read() or b"{}")

    def find_event(self, uuid: str) -> dict | None:
        res = self._post("/events/restSearch", {"returnFormat": "json", "uuid": uuid, "metadata": True})
        for item in res.get("response", []):
            ev = item.get("Event", item)
            if ev.get("uuid") == uuid:
                return ev
        return None

    def add_event(self, doc: dict) -> dict:
        return self._post("/events/add", doc)


@dataclass
class SeedResult:
    added: list[str] = field(default_factory=list)
    existing: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)


def seed(client: MispClient, corpus: Path, dry_run: bool = False, log=print) -> SeedResult:
    problems = check_corpus(corpus)
    if problems:
        raise ValueError("corpus incohérent, rien n'est chargé :\n  " + "\n  ".join(problems))
    _, fixtures = load_corpus(corpus)
    result = SeedResult()
    for f in fixtures:
        if f.entry["resultat_attendu"] == "rejete" or not f.valid_dir:
            continue                       # les exemples invalides ne sont jamais chargés
        current = client.find_event(f.uuid)
        if current is not None:
            tags = {t.get("name") for t in current.get("Tag", []) or []}
            if SYNTHETIC_TAG in tags or "[SYNTHÉTIQUE ZTC]" in current.get("info", ""):
                result.existing.append(f.id)
                log(f"  = {f.id} déjà présent ({f.uuid}), inchangé")
            else:
                result.conflicts.append(f.id)
                log(f"  ! {f.id} : l'UUID {f.uuid} appartient à un événement non synthétique, ignoré")
            continue
        if dry_run:
            log(f"  + {f.id} serait ajouté")
            result.added.append(f.id)
            continue
        created = client.add_event(f.doc)
        ev = created.get("Event", created) if isinstance(created, dict) else None
        event_id = str(ev.get("id", "")) if isinstance(ev, dict) else ""
        if not isinstance(ev, dict) or ev.get("uuid") != f.uuid or not re.fullmatch(r"[1-9][0-9]*", event_id):
            # Error payloads can contain sensitive server details. Never echo them.
            raise RuntimeError(f"{f.id} : MISP n'a pas confirmé la création de l'événement attendu")
        result.added.append(f.id)
        log(f"  + {f.id} ajouté (id MISP {ev.get('id', '?')})")
    return result


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="contrôle hors-ligne du corpus et du manifeste")
    s = sub.add_parser("seed", help="charge les événements valides dans MISP (idempotent)")
    s.add_argument("--url", default=os.environ.get("MISP_URL", "https://localhost"))
    s.add_argument("--insecure", action="store_true", help="accepter un certificat auto-signé (MISP local)")
    s.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    if args.cmd == "validate":
        problems = check_corpus(args.corpus)
        manifest, fixtures = load_corpus(args.corpus)
        n_valid = sum(f.entry["resultat_attendu"] != "rejete" for f in fixtures)
        for pb in problems:
            print(f"  ✗ {pb}")
        print(f"{n_valid} événements chargeables, {len(fixtures) - n_valid} exemples invalides : "
              + ("corpus OK" if not problems else f"{len(problems)} problème(s)"))
        return 1 if problems else 0

    key = os.environ.get("MISP_API_KEY", "")
    if not key and not args.dry_run:
        print("MISP_API_KEY non définie", file=sys.stderr)
        return 2
    client = MispClient(args.url, key, verify_tls=not args.insecure)
    print(f"Chargement du corpus dans {args.url}{' (simulation)' if args.dry_run else ''} :")
    try:
        r = seed(client, args.corpus, dry_run=args.dry_run)
    except urllib.error.HTTPError as e:
        print(f"Erreur MISP HTTP {e.code} sur {e.url}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, ValueError, RuntimeError) as e:
        print(f"Échec : {e}", file=sys.stderr)
        return 1
    print(f"Bilan : {len(r.added)} ajouté(s), {len(r.existing)} déjà présent(s), {len(r.conflicts)} conflit(s)")
    return 3 if r.conflicts else 0


if __name__ == "__main__":
    sys.exit(main())
