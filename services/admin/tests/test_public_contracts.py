import json
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate
from referencing import Registry, Resource
import yaml

from app.directory.adapters import HttpAdmissionSource
from support import ROOT, B


class PublicContractsTest(unittest.TestCase):
    def test_both_openapi_documents_are_valid(self):
        for name in ("admin.openapi.yaml", "admission.openapi.yaml"):
            path = ROOT / "Docs/contracts/public-key-directory" / name
            validate(yaml.safe_load(path.read_text(encoding="utf-8")), base_uri=path.as_uri())

    def test_approved_admission_public_fixture_matches_schema_and_adapter(self):
        directory = ROOT / "Docs/contracts/public-key-directory"
        schema = json.loads((directory / "admission.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        resources = [schema] + [json.loads(p.read_text(encoding="utf-8")) for p in
                               (ROOT / "Docs/contracts/v1/schemas").glob("*.json")]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in resources)
        fixture = json.loads((directory / "fixtures/approved-admission.json").read_text())
        Draft202012Validator(schema, registry=registry, format_checker=FormatChecker()).validate(fixture)
        result = HttpAdmissionSource.parse(fixture, B)
        self.assertEqual(result.org_id, B)
        self.assertEqual(result.publisher_account, fixture["publisher_account"])
