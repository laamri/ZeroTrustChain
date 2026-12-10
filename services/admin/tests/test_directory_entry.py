"""getDirectoryEntry (US-021) : entrée conforme à organization.schema.json, uniquement pour une organisation
admise, active on-chain avec le même compte, et ayant déclaré sa clé."""
import json
import tempfile
import unittest

import jsonschema
from referencing import Registry, Resource

from app.directory.domain import RegistryOrganization
from support import A, B, C, PATH, ROOT, Lab

SCHEMAS = ROOT / "Docs/contracts/v1/schemas"


def validator():
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")]
    registry = Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)
    schema = json.loads((SCHEMAS / "organization.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema, registry=registry, format_checker=jsonschema.FormatChecker())


class DirectoryEntryTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="directory-entry-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = Lab(self.temporary.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)

    def entry(self, target=B, caller=A, **auth):
        path = PATH.format(target).rsplit("/encryption-keys", 1)[0]
        return self.client.get(path, headers=self.lab.headers("GET", path, caller=caller, **auth))

    def test_entree_signee_et_conforme_apres_declaration(self):
        self.assertEqual(self.lab.publish(self.client).status_code, 201)
        self.lab.app.state.membership.profile = lambda org: {"display_name": "Org B",
                                                             "exchange_endpoint": "https://org-b.example/exchange"}
        response = self.entry()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        validator().validate(body)
        self.assertEqual(body["status"], "active")
        self.assertEqual(body["display_name"], "Org B")
        self.assertEqual(body["encryption_keys"][0]["kid"], self.lab.fixture["kid"])
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_sans_profil_nom_technique(self):
        self.lab.publish(self.client)
        body = self.entry().json()
        self.assertEqual(body["display_name"], "org-b")
        self.assertNotIn("exchange_endpoint", body)

    def test_sans_cle_declaree(self):
        self.assertEqual(self.entry().json()["code"], "NOT_FOUND")

    def test_organisation_suspendue(self):
        self.lab.publish(self.client)
        record = self.lab.registry.records[B]
        self.lab.registry.records[B] = RegistryOrganization(record.publisher_account, False)
        self.assertEqual(self.entry().json()["code"], "ORG_NOT_ACTIVE")

    def test_compte_on_chain_different(self):
        self.lab.publish(self.client)
        self.lab.registry.records[B] = RegistryOrganization("0x" + "f" * 40, True)
        self.assertEqual(self.entry().status_code, 403)

    def test_organisation_non_admise(self):
        self.lab.publish(self.client)
        self.lab.admissions.records.pop(C)
        self.assertEqual(self.entry(target=C).json()["code"], "NOT_FOUND")

    def test_requete_non_signee_ou_mal_signee(self):
        self.lab.publish(self.client)
        path = PATH.format(B).rsplit("/encryption-keys", 1)[0]
        self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.entry(signing_key=self.lab.signers[C]).json()["code"], "SIGNATURE_INVALID")


if __name__ == "__main__":
    unittest.main()
