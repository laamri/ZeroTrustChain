"""listDirectory (US-020) : annuaire authentifié des organisations actives ayant publié leur clé."""
import json
import tempfile
import unittest

from ztc_auth import ProblemError

from app.directory.domain import RegistryOrganization
from support import A, B, C, Lab
from test_directory_entry import validator

LIST = "/api/v1/directory/organizations"


class DirectoryListTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="directory-list-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = Lab(self.temporary.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)

    def listing(self, caller=A, **auth):
        return self.client.get(LIST, headers=self.lab.headers("GET", LIST, caller=caller, **auth))

    def publish(self, *orgs):
        for org in orgs:
            data = dict(self.lab.fixture, operation_id=self.lab.fixture["operation_id"][:-1] + "abc"[orgs.index(org)])
            # Même clé candidate approuvée pour les trois organisations de test : seule la propriété change.
            response = self.lab.publish(self.client, data, target=org, caller=org)
            self.assertEqual(response.status_code, 201, response.text)

    def test_liste_vide_sans_declaration(self):
        response = self.listing()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["items"], [])
        self.assertRegex(body["signed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_entrees_conformes_et_ordonnees(self):
        self.publish(C, B)
        self.lab.app.state.membership.profile = lambda org: {"display_name": "Org " + org[2],
                                                             "exchange_endpoint": "https://org.example/exchange"}
        body = self.listing().json()
        self.assertEqual([e["org_id"] for e in body["items"]], [B, C])
        for entry in body["items"]:
            validator().validate(entry)
            self.assertEqual(entry["status"], "active")
            self.assertEqual(len(entry["encryption_keys"]), 1)
            self.assertNotIn("private", json.dumps(entry).lower())

    def test_organisation_suspendue_ou_compte_divergent_exclus(self):
        self.publish(B, C)
        record = self.lab.registry.records[B]
        self.lab.registry.records[B] = RegistryOrganization(record.publisher_account, False)
        self.lab.registry.records[C] = RegistryOrganization("0x" + "f" * 40, True)
        self.assertEqual(self.listing().json()["items"], [])

    def test_organisation_plus_admise_exclue(self):
        self.publish(B)
        self.lab.admissions.records.pop(B)
        self.assertEqual(self.listing().json()["items"], [])

    def test_appelant_suspendu_refuse(self):
        self.publish(B)
        record = self.lab.registry.records[A]
        self.lab.registry.records[A] = RegistryOrganization(record.publisher_account, False)
        self.assertEqual(self.listing().json()["code"], "ORG_NOT_ACTIVE")

    def test_registre_injoignable_echec_ferme(self):
        self.publish(B)
        self.lab.registry.failure = OSError("besu down")
        response = self.listing()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "CHAIN_UNREACHABLE")

    def test_panne_de_registre_sur_une_entree_non_masquee(self):
        self.publish(B)
        calls = {"n": 0}
        original = self.lab.registry.resolve

        def flaky(org_id):
            calls["n"] += 1
            if org_id == B:
                raise ProblemError("CHAIN_UNREACHABLE")
            return original(org_id)
        self.lab.registry.resolve = flaky
        self.assertEqual(self.listing().json()["code"], "CHAIN_UNREACHABLE")

    def test_non_signee_ou_rejouee(self):
        self.assertEqual(self.client.get(LIST).status_code, 401)
        headers = self.lab.headers("GET", LIST, caller=A)
        self.assertEqual(self.client.get(LIST, headers=headers).status_code, 200)
        self.assertEqual(self.client.get(LIST, headers=headers).json()["code"], "REPLAY_DETECTED")
        self.assertEqual(self.listing(signing_key=self.lab.signers[B]).json()["code"], "SIGNATURE_INVALID")

    def test_corps_refuse(self):
        headers = self.lab.headers("GET", LIST, b"x", caller=A)
        self.assertEqual(self.client.request("GET", LIST, content=b"x", headers=headers).json()["code"],
                         "VALIDATION_FAILED")


if __name__ == "__main__":
    unittest.main()
