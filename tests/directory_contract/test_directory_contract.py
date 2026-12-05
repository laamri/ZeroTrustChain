"""Executable contract preparation, using an admission fake, never real Besu."""
import copy
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from openapi_spec_validator import validate
import yaml

sys.path.insert(0, str(Path(__file__).parent))
from contract_model import Admission, DirectoryModel, Refusal, crypto, fingerprint, ROOT

CONTRACT = ROOT / "Docs/contracts/public-key-directory"
NOW = "2026-12-05T12:00:00Z"
A, B = "0x" + "a" * 64, "0x" + "b" * 64


class FakeAdmission:
    """Trusted inputs stand in for approved US-015 data and current registry reads."""
    def __init__(self, records):
        self.records, self.unavailable = records, False

    def resolve(self, org_id):
        if self.unavailable:
            raise Refusal("CHAIN_UNREACHABLE")
        return self.records.get(org_id)


class DirectoryContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schemas = [json.loads(p.read_text(encoding="utf-8")) for p in
                   (ROOT / "Docs/contracts/v1/schemas").glob("*.json")]
        schema = json.loads((CONTRACT / "directory.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas + [schema])
        cls.registry = registry
        cls.validators = {n: Draft202012Validator({"$ref": schema["$id"] + "#/$defs/" + n},
            registry=registry, format_checker=FormatChecker()) for n in ("declaration", "entry")}
        cls.fixture = json.loads((CONTRACT / "fixtures/declaration.json").read_text(encoding="utf-8"))

    def setUp(self):
        self.signer = ed25519.Ed25519PrivateKey.generate()  # Ephemeral, never saved.
        self.signers = {A: ed25519.Ed25519PrivateKey.generate(), B: self.signer}
        record = Admission("0x" + "b" * 40, "active", self.signer.public_key(), "org-b-sig-v1",
                           self.fixture["public_key_pem"])
        self.port = FakeAdmission({B: record, A: replace(record, publisher="0x" + "a" * 40,
            signing_key=self.signers[A].public_key(), signing_kid="org-a-sig-v1")})
        self.model = DirectoryModel(self.port, self.validators["declaration"].validate)
        self.nonce = 0

    def signed(self, body=b"", *, method="POST", caller=B, target=None, chain=None, recipient=None):
        self.nonce += 1
        path = target or f"/api/v1/directory/organizations/{B}/encryption-keys"
        fields = dict(chain_id=chain or self.model.chain_id, recipient_org_id=recipient or self.model.coordinator,
            org_id=caller, kid="org-a-sig-v1" if caller == A else "org-b-sig-v1", method=method, target=path, body=body, date=NOW,
            nonce=crypto.b64u(self.nonce.to_bytes(16, "big")))
        return fields, crypto.sign_request(self.signers.get(caller, self.signer), **fields)

    def publish(self, data=None, caller=B, target=B, header=None):
        data = self.fixture if data is None else data
        body = json.dumps(data).encode()
        path = f"/api/v1/directory/organizations/{target}/encryption-keys"
        fields, signature = self.signed(body, caller=caller, target=path)
        actor = self.model.authenticate(fields, signature, NOW)
        return self.model.declare(actor, target, body, header or data["operation_id"], NOW)

    def refused(self, code, action):
        before = copy.deepcopy(self.model.entries)
        with self.assertRaises(Refusal) as caught:
            action()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(before, self.model.entries)

    def test_openapi_is_valid_and_all_external_refs_resolve(self):
        p = CONTRACT / "admin.openapi.yaml"
        validate(yaml.safe_load(p.read_text(encoding="utf-8")), base_uri=p.as_uri())

    def test_public_fixtures_and_semantic_fingerprint(self):
        self.validators["declaration"].validate(self.fixture)
        entry = json.loads((CONTRACT / "fixtures/entry.json").read_text(encoding="utf-8"))
        self.validators["entry"].validate(entry)
        self.assertEqual(fingerprint(entry["public_key_pem"])[1], entry["fingerprint_sha256"])
        for p in (CONTRACT / "fixtures/invalid").glob("*.json"):
            with self.subTest(fixture=p.name):
                self.refused("VALIDATION_FAILED", lambda p=p: self.publish(json.loads(p.read_text(encoding="utf-8"))))

    def test_new_routes_are_additive_and_public_key_projects_to_v1(self):
        old = yaml.safe_load((ROOT / "Docs/contracts/v1/openapi/admin.openapi.yaml").read_text(encoding="utf-8"))
        new = yaml.safe_load((CONTRACT / "admin.openapi.yaml").read_text(encoding="utf-8"))
        self.assertFalse(set(old["paths"]) & set(new["paths"]))
        self.assertEqual(new["info"]["x-owner-service"], "admin")
        entry = self.publish()
        key = {k: v for k, v in entry.items() if k not in ("org_id", "publisher_account")}
        organization = json.loads((ROOT / "Docs/contracts/v1/schemas/organization.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator({"$ref": organization["$id"] + "#/properties/encryption_keys/items"},
            registry=self.registry, format_checker=FormatChecker()).validate(key)

    def test_first_publication_and_member_read_return_only_public_data(self):
        entry = self.publish()
        self.validators["entry"].validate(entry)
        self.assertEqual(entry["publisher_account"], self.port.resolve(B).publisher)
        self.assertEqual(self.model.read(A, B, entry["kid"]), entry)
        self.assertEqual(set(entry), {"org_id", "publisher_account", "kid", "alg", "modulus_bits",
                                     "public_key_pem", "fingerprint_sha256", "not_before"})

    def test_other_organization_cannot_publish_for_b(self):
        self.refused("ACCESS_DENIED", lambda: self.publish(caller=A))

    def test_a_signing_key_cannot_authenticate_as_b(self):
        fields, _ = self.signed(caller=B)
        forged = crypto.sign_request(self.signers[A], **fields)
        self.refused("SIGNATURE_INVALID", lambda: self.model.authenticate(fields, forged, NOW))

    def test_untrusted_body_cannot_supply_org_or_account(self):
        for field, value in [("org_id", A), ("publisher_account", "0x" + "a" * 40)]:
            data = dict(self.fixture, **{field: value})
            self.refused("VALIDATION_FAILED", lambda: self.publish(data))

    def test_pending_suspended_and_unknown_callers_are_refused(self):
        for state in ("pending", "suspended"):
            self.port.records[B] = replace(self.port.records[B], status=state)
            self.refused("ORG_NOT_ACTIVE", lambda: self.publish())
        del self.port.records[B]
        self.refused("SIGNATURE_INVALID", lambda: self.publish())

    def test_registry_unavailability_fails_closed(self):
        self.port.unavailable = True
        self.refused("CHAIN_UNREACHABLE", lambda: self.publish())

    def test_rsa_fingerprint_is_independent_of_pem_line_endings(self):
        pem = self.fixture["public_key_pem"]
        self.assertEqual(fingerprint(pem)[1], fingerprint(pem.replace("\n", "\r\n"))[1])
        self.publish(dict(self.fixture, public_key_pem=pem.replace("\n", "\r\n")))

    def test_private_weak_and_wrong_algorithm_keys_are_rejected_without_echo(self):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        specimens = [private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode(),
                     private.public_key().public_bytes(serialization.Encoding.PEM,
                         serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                     self.signer.public_key().public_bytes(serialization.Encoding.PEM,
                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()]
        for pem in specimens:
            self.refused("VALIDATION_FAILED", lambda: self.publish(dict(self.fixture, public_key_pem=pem)))

    def test_valid_but_unapproved_candidate_is_rejected(self):
        pem = (ROOT / "Docs/contracts/v1/crypto/vectors/test-keys/org-A-enc-rsa3072.pub.pem").read_text()
        self.refused("VALIDATION_FAILED", lambda: self.publish(dict(self.fixture,
            public_key_pem=pem, fingerprint_sha256=fingerprint(pem)[1])))

    def test_retry_with_fresh_nonce_returns_original_entry_and_date(self):
        first = self.publish()
        self.assertEqual(first, self.publish())
        self.assertEqual(len(self.model.entries), 1)
        self.assertEqual(len(self.model.operations), 1)

    def test_changed_body_under_same_operation_is_idempotency_conflict(self):
        self.publish()
        self.refused("IDEMPOTENCY_CONFLICT", lambda: self.publish(dict(self.fixture, kid="another-kid")))

    def test_even_whitespace_changes_exact_body_idempotency_hash(self):
        self.publish()
        body = json.dumps(self.fixture, indent=2).encode()
        f, s = self.signed(body)
        caller = self.model.authenticate(f, s, NOW)
        self.refused("IDEMPOTENCY_CONFLICT", lambda: self.model.declare(caller, B, body,
            self.fixture["operation_id"], NOW))

    def test_published_account_binding_cannot_drift(self):
        self.publish()
        self.port.records[B] = replace(self.port.records[B], publisher="0x" + "c" * 40)
        self.refused("ACCESS_DENIED", lambda: self.model.read(A, B, self.fixture["kid"]))

    def test_nonce_retention_and_clock_boundary(self):
        f, s = self.signed()
        self.model.authenticate(f, s, "2026-12-05T12:02:00Z")
        later = dict(f, date="2026-12-05T12:12:00Z")
        signature = crypto.sign_request(self.signer, **later)
        self.model.authenticate(later, signature, "2026-12-05T12:12:00Z")

    def test_new_operation_cannot_replace_or_add_a_second_key(self):
        self.publish()
        data = dict(self.fixture, operation_id="00000000-0000-4000-8000-000000000002", kid="org-b-enc-v2")
        self.refused("CONFLICT", lambda: self.publish(data))

    def test_unsigned_operation_header_cannot_change_signed_body_operation(self):
        self.refused("VALIDATION_FAILED", lambda: self.publish(header="00000000-0000-4000-8000-000000000002"))

    def test_identical_signed_request_is_replay_even_for_an_idempotent_operation(self):
        body = json.dumps(self.fixture).encode()
        fields, signature = self.signed(body)
        self.model.authenticate(fields, signature, NOW)
        self.refused("REPLAY_DETECTED", lambda: self.model.authenticate(fields, signature, NOW))

    def test_invalid_signature_does_not_poison_nonce_cache(self):
        fields, signature = self.signed()
        self.refused("SIGNATURE_INVALID", lambda: self.model.authenticate(dict(fields, body=b"tampered"), signature, NOW))
        self.model.authenticate(fields, signature, NOW)

    def test_clock_chain_recipient_method_and_target_are_bound(self):
        fields, signature = self.signed()
        self.refused("CLOCK_SKEW", lambda: self.model.authenticate(fields, signature, "2026-12-05T12:02:01Z"))
        for overrides in [dict(chain=1), dict(recipient=A)]:
            f, s = self.signed(**overrides)
            self.refused("SIGNATURE_INVALID", lambda: self.model.authenticate(f, s, NOW))
        for changed in [dict(method="GET"), dict(target="/other")]:
            self.refused("SIGNATURE_INVALID", lambda: self.model.authenticate(dict(fields, **changed), signature, NOW))

    def test_suspension_blocks_cached_retry_and_reads_without_deleting_key(self):
        entry = self.publish()
        self.port.records[B] = replace(self.port.records[B], status="suspended")
        self.refused("ORG_NOT_ACTIVE", lambda: self.publish())
        self.refused("ORG_NOT_ACTIVE", lambda: self.model.read(A, B, entry["kid"]))
        self.assertEqual(self.model.entries[B], entry)

    def test_unknown_target_or_key_is_not_found(self):
        self.publish()
        self.refused("NOT_FOUND", lambda: self.model.read(A, "0x" + "c" * 64, "missing"))
        self.refused("NOT_FOUND", lambda: self.model.read(A, B, "missing"))

    def test_reader_cannot_use_local_admin_publication_flow(self):
        self.refused("ROLE_FORBIDDEN", lambda: self.model.declare(B, B, json.dumps(self.fixture).encode(),
            self.fixture["operation_id"], NOW, trusted_local_role="reader"))
