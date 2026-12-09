"""US-014 et US-015 : le code suit admin.openapi.yaml v1 (corps et réponses)."""
import tempfile
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
import json
import yaml

from admission_support import AdmissionLab
from app.membership.service import DECISION_SCHEMA, PROOF_SCHEMA, REQUEST_SCHEMA
from membership_support import BASE, MembershipLab
from support import ROOT

V1 = ROOT / "Docs/contracts/v1"
SPEC = yaml.safe_load((V1 / "openapi/admin.openapi.yaml").read_text(encoding="utf-8"))
OPENAPI_ID = "https://contracts.zerotrustchain.local/v1/openapi/admin.json"


def validator(schema):
    schemas = [json.loads(p.read_text(encoding="utf-8")) for p in (V1 / "schemas").glob("*.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    # Les $ref locales (#/components/schemas/...) sont résolues depuis le document enveloppe.
    document = {"$id": OPENAPI_ID, "components": {"schemas": SPEC["components"]["schemas"]}, **schema}
    return Draft202012Validator(document, registry=registry, format_checker=FormatChecker())


def response_schema(path, method, status):
    return SPEC["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]


class MembershipContractTest(unittest.TestCase):
    def test_request_schema_is_the_contract_request_body(self):
        body = SPEC["paths"][BASE]["post"]["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(REQUEST_SCHEMA, body)

    def test_tracking_route_uses_the_bearer_scheme_and_no_session(self):
        operation = SPEC["paths"][BASE + "/{request_id}/status"]["get"]
        self.assertEqual(operation["security"], [{"membershipTrackingToken": []}])
        self.assertEqual(SPEC["components"]["securitySchemes"]["membershipTrackingToken"]["scheme"], "bearer")

    def test_responses_match_the_contract(self):
        with tempfile.TemporaryDirectory(prefix="membership-contract-") as directory:
            lab = MembershipLab(directory)
            with lab.client() as client:
                created = lab.submit(client)
                validator(response_schema(BASE, "post", "201")).validate(created.json())
                request_id, token = created.json()["request_id"], created.json()["tracking_token"]
                followed = lab.follow(client, request_id, token).json()
                validator(response_schema(BASE + "/{request_id}/status", "get", "200")).validate(followed)
                listed = client.get(BASE, headers=lab.coordinator()).json()
                validator(response_schema(BASE, "get", "200")).validate(listed)
                detail = client.get(f"{BASE}/{request_id}", headers=lab.coordinator()).json()
                validator(response_schema(BASE + "/{request_id}", "get", "200")).validate(detail)
                problem = client.get(BASE).json()
                validator({"$ref": "../schemas/error.schema.json"}).validate(problem)

    def test_decision_and_proof_schemas_are_the_contract_request_bodies(self):
        def body(path, method):
            return SPEC["paths"][path][method]["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(DECISION_SCHEMA, body(BASE + "/{request_id}", "patch"))
        self.assertEqual(PROOF_SCHEMA, body(BASE + "/{request_id}/account-proof", "post"))
        for path in ("/account-challenge", "/account-proof"):
            operation = SPEC["paths"][BASE + "/{request_id}" + path]["post"]
            self.assertEqual(operation["security"], [{"membershipTrackingToken": []}])
            self.assertEqual(operation["x-roles"], ["anonymous"])

    def test_admission_responses_match_the_contract(self):
        with tempfile.TemporaryDirectory(prefix="admission-contract-") as directory:
            lab = AdmissionLab(directory)
            with lab.client() as client:
                request_id, token, account = lab.applicant(client)
                challenge = lab.challenge(client, request_id, token)
                validator(response_schema(BASE + "/{request_id}/account-challenge", "post", "201")).validate(
                    challenge.json())
                proved = lab.prove(client, request_id, token, challenge=challenge.json())
                validator(response_schema(BASE + "/{request_id}/account-proof", "post", "200")).validate(proved.json())
                started = lab.decide(client, request_id, lab.approval())
                detail_schema = validator(response_schema(BASE + "/{request_id}", "get", "200"))
                validator(response_schema(BASE + "/{request_id}", "patch", "202")).validate(started.json())
                admission = started.json()["admission"]
                lab.ledger.update(admission["operation_id"], state="confirmed", block_number=3)
                lab.register_on_chain(admission["org_id"], account.address)
                detail_schema.validate(lab.detail(client, request_id).json())
                followed = lab.follow(client, request_id, token).json()
                validator(response_schema(BASE + "/{request_id}/status", "get", "200")).validate(followed)
                for status in ("approving", "approved"):
                    listed = client.get(BASE, params={"status": status}, headers=lab.coordinator()).json()
                    validator(response_schema(BASE, "get", "200")).validate(listed)
                other, _, _ = lab.applicant(client, 2)
                rejected = lab.decide(client, other, {"decision": "reject", "reason": "Dossier incomplet."})
                detail_schema.validate(rejected.json())


if __name__ == "__main__":
    unittest.main()
