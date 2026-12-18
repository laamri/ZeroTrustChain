"""US-033 (SCRUM-44) — premier parcours complet A → B, refus pour C.

Mode « composé » (ce script) : les **vraies applications** des services sont lancées en processus et reliées
entre elles — CTI A et CTI B (routes, filtrage, import), sharing A, B et C (brouillon, chiffrement, enveloppes,
stockage, publication, API d'échange, réception, vérification, import). Les appels inter-services passent
par la pile ASGI réelle avec leurs authentifications réelles :
  - navigateur → sharing/CTI : jeton de passerelle Ed25519 (ztc_auth) ;
  - sharing → CTI : jeton d'appelant `service:sharing` ;
  - sharing B/C → API d'échange de A : requêtes signées Ed25519 (US-028), nonce, chain_id.
Sont **simulés** : le registre Besu (un registre en mémoire qui enregistre l'auteur, l'empreinte et les
destinataires de la commande `publish` soumise par sharing A), l'annuaire du coordinateur et les deux MISP
(PyMISP remplacé par un faux en mémoire). Aucune base n'est modifiée à la main : tout passe par les API.

    python tests/e2e/first_share/run_first_share.py --report Docs/evidence/US-033/first-share-report.json

Le rapport contient les versions (commit git), les assertions et les identifiants publics (publication,
version, empreinte, transaction simulée, événement MISP), jamais de clé ni de jeton ; un contrôle final le
vérifie. Code de sortie 0 seulement si toutes les assertions réussissent.
"""
from __future__ import annotations

import argparse
import atexit
import gc
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
for extra in ("libs/ztc_auth", "libs/ztc_chain", "tools/contracts"):
    sys.path.insert(0, str(ROOT / extra))
os.environ["ZTC_ROLE_MATRIX_FILE"] = str(ROOT / "Docs/contracts/v1/role-matrix.v1.json")
os.environ.setdefault("ZTC_CONTRACT_SCHEMAS_DIR", str(ROOT / "Docs/contracts/v1/schemas"))

import httpx  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from ztc_auth.testing import FakeCaller, FakeGateway  # noqa: E402


def _load_service(name: str) -> dict:
    """Importe le paquet `app` d'un service puis le retire de sys.modules : CTI et sharing coexistent."""
    sys.path.insert(0, str(ROOT / "services" / name))
    try:
        import app.main  # noqa: F401
        modules = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    finally:
        sys.path.remove(str(ROOT / "services" / name))
    if name != "sharing":  # sharing reste importé sous `app` (imports tardifs dans ses modules)
        for key in modules:
            del sys.modules[key]
    return modules


# Les deux services construisent une application à l'import : environnement jetable le temps de l'import.
_BOOT = Path(tempfile.mkdtemp(prefix="ztc-e2e-boot-"))
atexit.register(shutil.rmtree, _BOOT, True)
os.environ.update({"ORG_SLUG": "org-a", "ORG_ID": "0x" + "a1" * 32, "DATA_DIR": str(_BOOT / "data"),
                   "GATEWAY_PUBLIC_KEY_FILE": str(FakeGateway(_BOOT / "gw", "org-a", "0x" + "a1" * 32).public_key_file),
                   "CALLER_PUBLIC_KEY_DIR": str(_BOOT / "callers"), "SHARING_CALLER_PUBLIC_DIR": str(_BOOT / "callers"),
                   "MISP_SECRETS_DIR": str(_BOOT / "misp")})
CTI = _load_service("cti")
SHARING = _load_service("sharing")
cti_main, cti_misp = CTI["app.main"], CTI["app.misp"]
from app import main as sharing_main, packets  # noqa: E402
from app.cti_client import CtiClient  # noqa: E402
from app.directory import RecipientRejected, VerifiedKey, fingerprint  # noqa: E402
from app.receptions import RequestSigner  # noqa: E402

CHAIN_ID = 20261
ORGS = {"a": "0x" + "a1" * 32, "b": "0x" + "b2" * 32, "c": "0x" + "c3" * 32}
ACCOUNTS = {ORGS["a"]: "0x" + "a" * 40, ORGS["b"]: "0x" + "b" * 40, ORGS["c"]: "0x" + "c" * 40}
API_KEY = "cle-api-scenario-e2e-jetable"
MISP_URL = {"a": "https://misp-a.lab.test/", "b": "https://misp-b.lab.test/"}
EVENT_UUID = "3d6f0c1e-5b2a-4c3d-9e8f-1a2b3c4d5e6f"
ATTR = {k: f"3d6f0c1e-5b2a-4c3d-9e8f-00000000000{k}" for k in range(1, 4)}


# ------------------------------------------------------------------ MISP simulés (un corpus par URL)
def corpus_a() -> list:
    attrs = [
        {"uuid": ATTR[1], "type": "domain", "category": "Network activity", "value": "paie-rh.example",
         "to_ids": True, "distribution": "5"},
        {"uuid": ATTR[2], "type": "ip-dst", "category": "Network activity", "value": "198.51.100.23",
         "to_ids": True, "distribution": "5"},
        {"uuid": ATTR[3], "type": "comment", "category": "Other", "value": "note interne de l'analyste A",
         "to_ids": False, "distribution": "5", "comment": "ztc:observation"},
    ]
    return [{"Event": {"uuid": EVENT_UUID, "info": "[SYNTHÉTIQUE ZTC] Hameçonnage paie", "date": "2026-12-01",
                       "threat_level_id": "2", "analysis": "1", "distribution": "1", "published": False,
                       "Orgc": {"name": "ORGNAME-A"}, "Org": {"name": "ORGNAME-A"},
                       "Tag": [{"name": "tlp:green"}], "Attribute": attrs, "attribute_count": "3"}}]


class FakePyMISP:
    corpora: dict[str, list] = {}

    def __init__(self, url, key, **_kw):
        assert key == API_KEY
        self.url = url
        self.corpora.setdefault(url, [])

    def search(self, controller="events", return_format="json", pythonify=False, **params):
        found = [copy.deepcopy(r) for r in self.corpora[self.url]
                 if not params.get("uuid") or r["Event"]["uuid"] == params["uuid"]]
        if params.get("metadata"):
            for r in found:
                r["Event"].pop("Attribute", None)
        return found

    def add_event(self, event, pythonify=False):
        if any(r["Event"]["uuid"] == event["uuid"] for r in self.corpora[self.url]):
            return {"errors": (403, "Event already exists")}
        stored = copy.deepcopy(event)
        stored.update({"Orgc": {"name": "LOCAL"}, "Org": {"name": "LOCAL"},
                       "attribute_count": str(len(event.get("Attribute", [])))})
        self.corpora[self.url].append({"Event": stored})
        return {"Event": copy.deepcopy(stored)}


# ------------------------------------------------------------------ registre et annuaire simulés
class Registry:
    """Registre en mémoire : la commande `publish` de sharing A devient une preuve (auteur = organisation A)."""

    def __init__(self):
        self.proofs, self.ops, self.block = {}, {}, 100

    def ledger_for(self, org_id):
        registry = self

        class Ledger:
            def submit(self, operation_id, body):
                assert body["action"] == "publish"
                registry.block += 1
                tx = "0x" + hashlib.sha256(operation_id.encode()).hexdigest()
                registry.proofs[(body["publication_id"], body["version"])] = {
                    "publication_id": body["publication_id"], "version": body["version"],
                    "previous_version": body["previous_version"], "author_org_id": org_id,
                    "author_account": ACCOUNTS[org_id], "ciphertext_hash": body["ciphertext_hash"],
                    "recipients": list(body["recipients"]), "status": "active",
                    "tx": {"tx_hash": tx, "block_number": registry.block, "confirmed_at": now()},
                    "recorded_at": now()}
                registry.ops[operation_id] = {"operation_id": operation_id, "state": "confirmed", "tx_hash": tx,
                                              "block_number": registry.block, "confirmed_at": now()}
                return {"operation_id": operation_id, "state": "submitted", "tx_hash": tx}

            def get(self, operation_id):
                return registry.ops[operation_id]

        return Ledger()

    def proof(self, publication_id, version):
        from ztc_auth import ProblemError
        if (publication_id, version) not in self.proofs:
            raise ProblemError("NOT_FOUND")
        return copy.deepcopy(self.proofs[(publication_id, version)])

    def status(self, org_id):
        return "active" if org_id in ACCOUNTS else "unknown"


class Keys:
    def __init__(self):
        self.enc = {o: rsa.generate_private_key(public_exponent=65537, key_size=3072) for o in ORGS.values()}
        self.sig = {o: ed25519.Ed25519PrivateKey.generate() for o in ORGS.values()}


class Directory:
    """Vue de l'annuaire du coordinateur depuis une organisation (clé de signature propre à `self_org`)."""

    def __init__(self, keys: Keys, self_org: str):
        self.keys, self.self_org = keys, self_org

    @staticmethod
    def slug(org):
        return "org-" + next(k for k, v in ORGS.items() if v == org)

    def verify(self, org_id):
        if org_id not in self.keys.enc:
            raise RecipientRejected("absente")
        public = self.keys.enc[org_id].public_key()
        return VerifiedKey(org_id, self.slug(org_id).upper(), f"{self.slug(org_id)}-enc-2026", fingerprint(public), public)

    def entry(self, org_id):
        if org_id not in self.keys.sig:
            raise RecipientRejected("absente")
        raw = self.keys.sig[org_id].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"org_id": org_id, "display_name": self.slug(org_id).upper(), "status": "active",
                "exchange_endpoint": f"https://exchange.{self.slug(org_id)}.lab.local",
                "request_signing_keys": [{"kid": f"{self.slug(org_id)}-sig-2026", "alg": "Ed25519",
                                          "public_key": base64.urlsafe_b64encode(raw).decode().rstrip("="),
                                          "not_before": "2026-01-01T00:00:00Z", "revoked_at": None}]}

    def request_signer(self):
        return RequestSigner(self.self_org, f"{self.slug(self.self_org)}-sig-2026", self.keys.sig[self.self_org], CHAIN_ID)


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def forward(clients: dict[str, TestClient]):
    """Transport httpx → application ASGI choisie par l'hôte (pile réelle : middlewares, authentifications)."""
    def handler(request: httpx.Request) -> httpx.Response:
        client = clients.get(request.url.host)
        if client is None:
            raise httpx.ConnectError(f"hôte inconnu {request.url.host}")
        target = request.url.raw_path.decode()
        r = client.request(request.method, target, headers=dict(request.headers), content=request.content)
        return httpx.Response(r.status_code, headers=r.headers, content=r.content)
    return httpx.MockTransport(handler)


# ------------------------------------------------------------------ scénario
class Scenario:
    def __init__(self, work: Path):
        self.work, self.keys, self.registry = work, Keys(), Registry()
        self.assertions, self.refs = [], {}
        FakePyMISP.corpora = {MISP_URL["a"]: corpus_a(), MISP_URL["b"]: []}
        cti_misp.PyMISP = FakePyMISP
        self.gateways = {k: FakeGateway(work / f"gw-{k}", f"org-{k}", v) for k, v in ORGS.items()}
        self.exchange_clients: dict[str, TestClient] = {}
        self.cti = {k: self._cti(k) for k in ("a", "b")}
        self.sharing = {k: self._sharing(k) for k in ORGS}

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.assertions.append({"assertion": name, "ok": bool(ok), **({"detail": detail} if detail else {})})
        print(("  OK   " if ok else "  ÉCHEC ") + name + (f" — {detail}" if detail and not ok else ""))

    def _env(self, k: str, service: str) -> None:
        data = self.work / f"{service}-{k}"
        os.environ.update({"ORG_SLUG": f"org-{k}", "ORG_ID": ORGS[k], "DATA_DIR": str(data / "data"),
                           "GATEWAY_PUBLIC_KEY_FILE": str(self.gateways[k].public_key_file),
                           "CALLER_PUBLIC_KEY_DIR": str(self.work / f"callers-{k}"),
                           "SHARING_CALLER_PUBLIC_DIR": str(self.work / f"callers-{k}"),
                           "MISP_SECRETS_DIR": str(data / "misp-secrets"), "CHAIN_ID": str(CHAIN_ID)})
        for name in ("CHAIN_URL", "CTI_URL", "DIRECTORY_URL"):
            os.environ.pop(name, None)

    def _cti(self, k: str) -> TestClient:
        self._env(k, "cti")
        secrets_dir = Path(os.environ["MISP_SECRETS_DIR"])
        secrets_dir.mkdir(parents=True)
        (secrets_dir / "misp_api_key").write_text(API_KEY, encoding="utf-8")
        client = TestClient(cti_main.create_app(), raise_server_exceptions=False)
        client.app.state.misp_config_store.save(MISP_URL[k].rstrip("/"), "misp_api_key")
        return client

    def _sharing(self, k: str) -> TestClient:
        self._env(k, "sharing")
        org = ORGS[k]
        cti = None
        if k in self.cti:
            caller = FakeCaller(self.work / f"callers-{k}", f"org-{k}", "sharing")
            cti = CtiClient(f"http://cti-org-{k}", caller.issuer, transport=forward({f"cti-org-{k}": self.cti[k]}))
        ring_dir = self.work / f"keyring-{k}"
        ring_dir.mkdir()
        (ring_dir / f"org-{k}-enc-2026.pem").write_bytes(self.keys.enc[org].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.environ["ENCRYPTION_PRIVATE_KEY_DIR"] = str(ring_dir)
        app = sharing_main.create_app(cti=cti, directory=Directory(self.keys, org), ledger=self.registry.ledger_for(org),
                                      chain=self.registry, exchange_transport=forward(self.exchange_clients))
        publisher = app.state.publisher
        publisher.background, publisher.sleep, publisher.poll_timeout = False, lambda _s: None, 0.0
        client = TestClient(app, raise_server_exceptions=False)
        self.exchange_clients[f"exchange.org-{k}.lab.local"] = client
        return client

    def h(self, k, role, service="sharing", key=False):
        out = self.gateways[k].headers(role, service)
        if key:
            out["Idempotency-Key"] = str(uuid.uuid4())
        return out

    def run(self) -> bool:
        a, b, c = self.sharing["a"], self.sharing["b"], self.sharing["c"]
        print("1. A sélectionne un événement de son MISP")
        listing = self.cti["a"].get(cti_main.EVENTS_PATH, headers=self.h("a", "reader", "cti"))
        self.check("CTI A liste l'événement source", listing.status_code == 200 and EVENT_UUID in listing.text)

        print("2. A prépare un brouillon pour B (filtrage par CTI A, chiffrement, enveloppes)")
        r = a.post(sharing_main.DRAFTS_PATH, headers=self.h("a", "contributor", key=True), json={
            "source_event_uuid": EVENT_UUID, "selected_attribute_uuids": [ATTR[1], ATTR[2]], "recipients": [ORGS["b"]]})
        self.check("brouillon créé", r.status_code == 201, r.text[:200])
        draft = r.json()
        pub = draft.get("publication_id")

        print("3. A publie : paquet stocké, preuve confirmée")
        r = a.post(f"{sharing_main.DRAFTS_PATH}/{draft['draft_id']}/publish", headers=self.h("a", "contributor", key=True))
        done = r.json()
        self.check("publication disponible", r.status_code == 202 and done.get("state") == "available", r.text[:200])
        proof = self.registry.proof(pub, 1)
        stored = a.app.state.packet_store.get(pub, 1)
        self.check("preuve : auteur = A et compte de A", proof["author_org_id"] == ORGS["a"]
                   and proof["author_account"] == ACCOUNTS[ORGS["a"]])
        self.check("preuve : empreinte = paquet stocké chez A",
                   proof["ciphertext_hash"] == packets.fingerprint(stored.blob) == done.get("ciphertext_sha256"))
        self.check("preuve : destinataires = [B]", proof["recipients"] == [ORGS["b"]])
        self.check("paquet de A ne contient pas le clair", b"paie-rh.example" not in stored.blob)
        self.refs.update(publication_id=pub, version=1, ciphertext_sha256=proof["ciphertext_hash"],
                         tx_hash_simule=proof["tx"]["tx_hash"], author_account=proof["author_account"])

        print("4. B récupère, vérifie, prévisualise")
        r = b.post(sharing_main.RECEPTIONS_PATH, headers=self.h("b", "contributor", key=True),
                   json={"publication_id": pub, "version": 1})
        task = r.json()
        self.check("réception B vérifiée", r.status_code == 202 and task.get("state") == "verified", r.text[:200])
        self.check("B : empreinte recalculée = preuve", task.get("verification", {}).get("computed_sha256")
                   == proof["ciphertext_hash"] and task["verification"]["match"] is True)
        preview = b.get(f"{sharing_main.RECEPTIONS_PATH}/{task['import_id']}/preview", headers=self.h("b", "reader")).json()
        values = [x["value"] for x in preview.get("content", {}).get("attributes", [])]
        self.check("prévisualisation = sélection de A", values == ["paie-rh.example", "198.51.100.23"], str(values))
        self.check("restrictions conservées", preview.get("restrictions", {}).get("tlp") == "green")
        self.check("note interne de A absente", "note interne" not in json.dumps(preview, ensure_ascii=False))

        print("5. B importe dans son MISP")
        r = b.post(f"{sharing_main.RECEPTIONS_PATH}/{task['import_id']}/import", headers=self.h("b", "contributor", key=True))
        imported = r.json()
        self.check("import B", r.status_code == 200 and imported.get("state") == "imported", r.text[:200])
        event = next((e["Event"] for e in FakePyMISP.corpora[MISP_URL["b"]]
                      if e["Event"]["uuid"] == imported.get("misp_event_uuid")), None)
        tags = {t["name"] for t in (event or {}).get("Tag", [])}
        self.check("MISP B : bonne publication et version", f'ztc:publication="{pub}"' in tags and 'ztc:version="1"' in tags)
        self.check("MISP B : source A et empreinte", f'ztc:source-org="{ORGS["a"]}"' in tags
                   and f'ztc:ciphertext-sha256="{proof["ciphertext_hash"]}"' in tags)
        self.check("MISP B : diffusion locale", event is not None and event["distribution"] == "0" and not event["published"])
        again = b.post(f"{sharing_main.RECEPTIONS_PATH}/{task['import_id']}/import", headers=self.h("b", "contributor", key=True))
        self.check("second import : même événement, pas de doublon", again.json().get("misp_event_uuid")
                   == imported.get("misp_event_uuid") and len(FakePyMISP.corpora[MISP_URL["b"]]) == 1)
        self.refs["misp_event_uuid_b"] = imported.get("misp_event_uuid")

        print("6. C tente la récupération")
        r = c.post(sharing_main.RECEPTIONS_PATH, headers=self.h("c", "contributor", key=True),
                   json={"publication_id": pub, "version": 1})
        self.check("C : aucune preuve qui lui soit destinée (404)", r.status_code == 404, r.text[:200])
        signer = Directory(self.keys, ORGS["c"]).request_signer()
        for what in ("package", "key-envelope"):
            status, body, _ = self._direct(signer, pub, what)
            self.check(f"C : {what} refusé par A ({status})", status == 403 and b"paie-rh" not in body)
        self.check("C : aucun fichier de réception", not any((self.work / "sharing-c" / "data" / "receptions").rglob("*.cti1")))
        self.check("C : aucun MISP alimenté (C n'a pas de CTI ; MISP A et B seuls existent)",
                   set(FakePyMISP.corpora) == set(MISP_URL.values()))
        return all(x["ok"] for x in self.assertions)

    def _direct(self, signer, pub, what):
        """Requête signée de C directement vers l'API d'échange de A (contournement du contrôle de C)."""
        from ztc_auth.exchange import sign_headers
        target = f"/exchange/v1/publications/{pub}/versions/1/{what}"
        headers = sign_headers(signer.private_key, chain_id=signer.chain_id, org_id=signer.org_id, kid=signer.kid,
                               recipient_org_id=ORGS["a"], method="GET", target=target)
        r = self.exchange_clients["exchange.org-a.lab.local"].get(target, headers=headers)
        return r.status_code, r.content, r.headers


def git_version() -> dict:
    def out(*cmd):
        try:
            return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    return {"commit": out("git", "rev-parse", "HEAD"), "branch": out("git", "rev-parse", "--abbrev-ref", "HEAD"),
            "python": sys.version.split()[0]}


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ztc-first-share-") as tmp:
        scenario = Scenario(Path(tmp))
        ok = scenario.run()
        # Windows: legacy test-service SQLite cycles must be released before the
        # TemporaryDirectory cleanup (SCRUM-77; no operator data is involved).
        gc.collect()
    report = {"scenario": "US-033 premier partage A → B, refus C", "mode": "composé en processus",
              "simule": ["registre Besu", "annuaire du coordinateur", "MISP A et B (PyMISP)"],
              "reel": ["applications CTI A/B et sharing A/B/C", "chiffrement, enveloppes, empreintes",
                       "jetons passerelle et appelant", "requêtes d'échange signées"],
              "versions": git_version(), "generated_at": now(), "references": scenario.refs,
              "assertions": scenario.assertions, "result": "succès" if ok else "échec"}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    leaks = [s for s in (API_KEY, "PRIVATE KEY", "Bearer ") if s in text]
    if leaks:
        print("ÉCHEC : le rapport contient un secret", file=sys.stderr)
        return 1
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(text + "\n", encoding="utf-8")
    print(f"\n{sum(x['ok'] for x in scenario.assertions)}/{len(scenario.assertions)} assertions — {report['result']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
