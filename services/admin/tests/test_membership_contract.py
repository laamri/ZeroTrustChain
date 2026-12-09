"""US-014 : le code suit admin.openapi.yaml v1 (corps de dépôt et réponses)."""
import tempfile
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
import json
import yaml

from app.membership.service import REQUEST_SCHEMA
from membership_support import BASE, MembershipLab
from support import ROOT

V1 = ROOT / "Docs/contracts/v1"
SPEC = yaml.safe_load((V1 / "openapi/admin.openapi.yaml").read_text(encoding="utf-8"))
OPENAPI_ID = "https://contracts.zerotrustchain.local/v1/openapi/admin.json"


def validator(schema):
    schemas = [json.loads(p.read_text(encoding="utf-8")) for p in (V1 / "schemas").glob("*.json")]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
    return Draft202012Validator({"$id": OPENAPI_ID, **schema}, registry=registry, format_checker=FormatChecker())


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


if __name__ == "__main__":
    unittest.main()
