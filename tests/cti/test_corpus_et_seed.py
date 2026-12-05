"""Tests du corpus synthétique et de seed-misp (SCRUM-17). Hors-ligne : MISP est simulé.

Lancement : python -m unittest discover -s tests -t .
"""
import copy
import importlib.util
import ipaddress
import json
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "fixtures" / "cti"
_spec = importlib.util.spec_from_file_location("seed_misp", ROOT / "scripts" / "seed_misp.py")
seed_misp = importlib.util.module_from_spec(_spec)
sys.modules["seed_misp"] = seed_misp
_spec.loader.exec_module(seed_misp)

API_KEY = "cle-de-test-du-faux-misp"


class FakeMisp:
    """Sous-ensemble de l'API MISP : /events/restSearch (par uuid) et /events/add."""

    def __init__(self):
        self.events: dict[str, dict] = {}
        self.adds = 0
        self.unauthorized = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                if self.headers.get("Authorization") != API_KEY:
                    fake.unauthorized += 1
                    return self._send(403, {"message": "Authentication failed"})
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
                if self.path == "/events/restSearch":
                    ev = fake.events.get(body.get("uuid"))
                    return self._send(200, {"response": [{"Event": ev}] if ev else []})
                if self.path == "/events/add":
                    ev = copy.deepcopy(body["Event"])
                    if ev["uuid"] in fake.events:
                        return self._send(403, {"message": "Event already exists"})
                    ev["id"] = str(len(fake.events) + 1)
                    fake.events[ev["uuid"]] = ev
                    fake.adds += 1
                    return self._send(200, {"Event": ev})
                return self._send(404, {"message": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest, cls.fixtures = seed_misp.load_corpus(CORPUS)
        cls.valid = [f for f in cls.fixtures if f.entry["resultat_attendu"] != "rejete"]
        cls.invalid = [f for f in cls.fixtures if f.entry["resultat_attendu"] == "rejete"]

    def test_corpus_coherent(self):
        self.assertEqual(seed_misp.check_corpus(CORPUS), [])

    def test_au_moins_dix_evenements_valides(self):
        self.assertGreaterEqual(len(self.valid), 10)

    def test_marqueur_synthetique_partout(self):
        for f in self.valid:
            ev = f.doc["Event"]
            self.assertIn(seed_misp.SYNTHETIC_TAG, {t["name"] for t in ev["Tag"]}, f.id)
            self.assertTrue(ev["info"].startswith("[SYNTHÉTIQUE ZTC]"), f.id)

    def test_types_couverts(self):
        types = {a["type"] for f in self.valid for a in f.doc["Event"]["Attribute"]}
        for needed in ("domain", "ip-dst", "sha256", "text"):
            self.assertIn(needed, types)
        self.assertTrue(any("first_seen" in a for f in self.valid for a in f.doc["Event"]["Attribute"]))

    def test_ip_uniquement_de_documentation(self):
        for f in self.valid:
            for a in f.doc["Event"]["Attribute"]:
                vals = [a["value"].split("|")[1]] if a["type"] == "domain|ip" else (
                    [a["value"]] if a["type"] in ("ip-src", "ip-dst") else [])
                for v in vals:
                    ip = ipaddress.ip_address(v)
                    self.assertTrue(any(ip in n for n in seed_misp.DOC_NETWORKS), f"{f.id} {v}")

    def test_cas_particuliers_presents(self):
        by_result = {}
        for f in self.valid:
            by_result.setdefault(f.entry["resultat_attendu"], []).append(f)
        self.assertIn("doublon", by_result)
        self.assertIn("faux_positif", by_result)
        v2 = by_result["correction"][0]
        v1 = next(f for f in self.valid if f.id == v2.entry["remplace"])
        self.assertEqual(v1.entry["remplace_par"], v2.id)
        dup = by_result["doublon"][0]
        orig = next(f for f in self.valid if f.id == dup.entry["doublon_de"])
        values = lambda f: {(a["type"], a["value"]) for a in f.doc["Event"]["Attribute"]}
        self.assertEqual(values(dup), values(orig))
        self.assertNotEqual(dup.uuid, orig.uuid)

    def test_organisations_abc(self):
        self.assertEqual(set(self.manifest["organisations"]), {"A", "B", "C"})
        for f in self.valid:
            r = f.entry["restrictions"]
            self.assertEqual(r["producteur"], "A")
            self.assertIn("C", r["refuses"], f"{f.id} : C doit toujours être refusée")
        self.assertTrue(any("B" in f.entry["restrictions"]["refuses"] for f in self.valid),
                        "au moins un événement doit aussi refuser B (TLP:RED)")

    def test_chaque_invalide_rejete_pour_la_bonne_raison(self):
        self.assertGreaterEqual(len(self.invalid), 5)
        for f in self.invalid:
            self.assertEqual(f.path.parent.name, "invalid", f.id)
            self.assertIn(f.entry["erreur_attendue"], seed_misp.validate_event(f.doc), f.id)

    def test_tous_les_fichiers_sont_au_manifeste(self):
        on_disk = {p.resolve() for d in ("valid", "invalid") for p in (CORPUS / d).glob("*.json")}
        self.assertEqual(on_disk, {f.path.resolve() for f in self.fixtures})


class SeedTest(unittest.TestCase):
    def setUp(self):
        self.misp = FakeMisp()
        self.client = seed_misp.MispClient(self.misp.url, API_KEY)
        self.quiet = lambda *a, **k: None

    def tearDown(self):
        self.misp.close()

    def test_chargement_puis_rechargement_sans_doublon(self):
        first = seed_misp.seed(self.client, CORPUS, log=self.quiet)
        self.assertEqual(len(first.added), 12)
        second = seed_misp.seed(self.client, CORPUS, log=self.quiet)
        self.assertEqual(second.added, [])
        self.assertEqual(len(second.existing), 12)
        self.assertEqual(len(self.misp.events), 12)
        self.assertEqual(self.misp.adds, 12)

    def test_invalides_jamais_charges(self):
        seed_misp.seed(self.client, CORPUS, log=self.quiet)
        _, fixtures = seed_misp.load_corpus(CORPUS)
        invalid_uuids = {f.uuid for f in fixtures if f.entry["resultat_attendu"] == "rejete"}
        self.assertFalse(invalid_uuids & set(self.misp.events))

    def test_donnees_existantes_conservees(self):
        autre = {"uuid": "11111111-1111-4111-8111-111111111111", "info": "événement réel existant", "Tag": []}
        self.misp.events[autre["uuid"]] = copy.deepcopy(autre)
        _, fixtures = seed_misp.load_corpus(CORPUS)
        collision = {"uuid": fixtures[0].uuid, "info": "événement non synthétique au même UUID", "Tag": []}
        self.misp.events[collision["uuid"]] = copy.deepcopy(collision)

        r = seed_misp.seed(self.client, CORPUS, log=self.quiet)
        self.assertEqual(r.conflicts, [fixtures[0].id])
        self.assertEqual(self.misp.events[autre["uuid"]], autre)
        self.assertEqual(self.misp.events[collision["uuid"]], collision)
        self.assertEqual(len(r.added), 11)

    def test_simulation_ne_charge_rien(self):
        r = seed_misp.seed(self.client, CORPUS, dry_run=True, log=self.quiet)
        self.assertEqual(len(r.added), 12)
        self.assertEqual(self.misp.events, {})

    def test_cle_invalide_refusee(self):
        bad = seed_misp.MispClient(self.misp.url, "mauvaise-cle")
        with self.assertRaises(seed_misp.urllib.error.HTTPError):
            seed_misp.seed(bad, CORPUS, log=self.quiet)
        self.assertEqual(self.misp.events, {})

    def test_reponse_ajout_non_confirmee_refusee_sans_diagnostic_sensible(self):
        _, fixtures = seed_misp.load_corpus(CORPUS)
        uuid = fixtures[0].uuid
        sensitive = "detail-serveur-a-ne-pas-afficher"
        responses = [
            {}, None, [], {"errors": sensitive}, {"Event": {}}, {"Event": None},
            {"Event": {"uuid": uuid}}, {"Event": {"id": "1"}},
            {"Event": {"uuid": sensitive, "id": "1"}},
            *({"Event": {"uuid": uuid, "id": invalid}} for invalid in [None, "", "0", -1, True, "invalid"]),
        ]
        for response in responses:
            with self.subTest(response_type=type(response).__name__), \
                    patch.object(self.client, "add_event", return_value=response):
                lines = []
                with self.assertRaisesRegex(RuntimeError, "pas confirmé") as caught:
                    seed_misp.seed(self.client, CORPUS, log=lines.append)
                self.assertNotIn(sensitive, str(caught.exception))
                self.assertFalse(lines)
                self.assertEqual(self.misp.events, {})

    def test_corpus_incoherent_rien_charge(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "cti"
            shutil.copytree(CORPUS, broken)
            # un exemple invalide glissé dans valid/ doit bloquer tout le chargement
            shutil.copy(broken / "invalid" / "inv-002.json", broken / "valid" / "inv-002.json")
            m = json.loads((broken / "manifest.json").read_text(encoding="utf-8"))
            for e in m["fixtures"]:
                if e["id"] == "inv-002":
                    e["fichier"] = "valid/inv-002.json"
            (broken / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaises(ValueError):
                seed_misp.seed(self.client, broken, log=self.quiet)
        self.assertEqual(self.misp.events, {})

    def test_la_cle_n_est_jamais_affichee(self):
        lines = []
        seed_misp.seed(self.client, CORPUS, log=lines.append)
        self.assertNotIn(API_KEY, "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
