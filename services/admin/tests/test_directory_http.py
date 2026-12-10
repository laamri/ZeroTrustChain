import concurrent.futures
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
import jwt

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth import ProblemError
from ztc_auth import Principal, ServiceTokenIssuer

from app.main import create_app
from app.directory.domain import public_rsa
from support import A, B, C, D, ROOT, PATH, Lab


class DirectoryHttpTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="directory-http-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = Lab(self.temporary.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)

    def error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.json()["code"], code)
        self.assertEqual(response.headers["content-type"], "application/problem+json")

    def test_valid_declaration_and_authenticated_cross_org_read(self):
        response = self.lab.publish(self.client)
        self.assertEqual(response.status_code, 201, response.text)
        result = self.lab.read(self.client)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json(), response.json())
        entry = result.json()
        self.assertEqual(entry["publisher_account"], self.lab.registry.records[B].publisher_account)
        self.assertEqual(entry["fingerprint_sha256"], public_rsa(entry["public_key_pem"])[1])
        self.assertEqual(set(entry), {"org_id", "publisher_account", "kid", "alg", "modulus_bits",
                                     "public_key_pem", "fingerprint_sha256", "not_before"})
        self.assertEqual(result.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["location"], PATH.format(B) + "/" + entry["kid"])

    def test_http_and_spoofed_forwarded_https_are_refused(self):
        body = json.dumps(self.lab.fixture).encode()
        headers = self.lab.headers("POST", PATH.format(B), body)
        headers.update({"Idempotency-Key": self.lab.fixture["operation_id"], "X-Forwarded-Proto": "https"})
        with TestClient(self.lab.app, base_url="http://directory.test") as client:
            self.error(client.post(PATH.format(B), content=body, headers=headers), 401, "UNAUTHENTICATED")

    def test_missing_or_duplicate_authentication_headers(self):
        path = PATH.format(B) + "/" + self.lab.fixture["kid"]
        self.error(self.client.get(path), 401, "UNAUTHENTICATED")
        for field in ("CTI-Share-Org", "CTI-Share-Kid", "CTI-Share-Date", "CTI-Share-Nonce",
                      "CTI-Share-Content-SHA256", "CTI-Share-Signature"):
            headers = self.lab.headers("GET", path)
            del headers[field]
            self.error(self.client.get(path, headers=headers), 401, "UNAUTHENTICATED")
        headers = list(self.lab.headers("GET", path).items())
        headers.append(("CTI-Share-Org", B))
        self.error(self.client.get(path, headers=headers), 401, "UNAUTHENTICATED")

    def test_signatures_bind_body_path_method_chain_and_coordinator(self):
        body = json.dumps(self.lab.fixture).encode()
        path = PATH.format(B)
        headers = self.lab.headers("POST", path, body)
        headers["Idempotency-Key"] = self.lab.fixture["operation_id"]
        self.error(self.client.post(path, content=body + b" ", headers=headers), 401, "SIGNATURE_INVALID")
        headers["CTI-Share-Content-SHA256"] = hashlib.sha256(body + b" ").hexdigest()
        self.error(self.client.post(path, content=body + b" ", headers=headers), 401, "SIGNATURE_INVALID")
        for kwargs in [dict(chain=1), dict(recipient=A), dict(signing_key=self.lab.signers[A])]:
            self.error(self.lab.publish(self.client, **kwargs), 401, "SIGNATURE_INVALID")
        headers = self.lab.headers("POST", PATH.format(A), body)
        headers["Idempotency-Key"] = self.lab.fixture["operation_id"]
        self.error(self.client.post(path, content=body, headers=headers), 401, "SIGNATURE_INVALID")
        get_path = path + "/" + self.lab.fixture["kid"]
        self.error(self.client.get(get_path, headers=self.lab.headers("POST", get_path)), 401, "SIGNATURE_INVALID")

    def test_clock_window_and_revoked_or_future_signing_keys(self):
        for delta in (-121, 121):
            date = (self.lab.now + timedelta(seconds=delta)).isoformat().replace("+00:00", "Z")
            self.error(self.lab.publish(self.client, date=date), 401, "CLOCK_SKEW")
        original = self.lab.admissions.records[B]
        key = original.signing_keys[0]
        for changed in [replace(key, revoked_at=self.lab.now), replace(key, not_before=self.lab.now + timedelta(seconds=1))]:
            self.lab.admissions.records[B] = replace(original, signing_keys=(changed,))
            self.error(self.lab.publish(self.client), 401, "SIGNATURE_INVALID")

    def test_active_organization_cannot_impersonate_b(self):
        self.error(self.lab.publish(self.client, caller=A), 403, "ACCESS_DENIED")
        for field, value in [("org_id", A), ("publisher_account", "0x" + "a" * 40), ("role", "org_admin")]:
            self.error(self.lab.publish(self.client, dict(self.lab.fixture, **{field: value})), 422, "VALIDATION_FAILED")

    def test_gateway_proof_is_required_and_must_authorize_org_admin(self):
        for role in ("reader", "contributor", "coordinator", "unknown"):
            self.error(self.lab.publish(self.client, role=role), 403, "ROLE_FORBIDDEN")
        self.error(self.lab.publish(self.client, audience="sharing"), 401, "UNAUTHENTICATED")
        self.error(self.lab.publish(self.client, gateway=self.lab.signers[B]), 401, "UNAUTHENTICATED")
        self.error(self.lab.publish(self.client, gateway=self.lab.gateways[A]), 401, "UNAUTHENTICATED")
        body = json.dumps(self.lab.fixture).encode()
        headers = self.lab.headers("POST", PATH.format(B), body)
        headers.pop("Authorization")
        headers.update({"Idempotency-Key": self.lab.fixture["operation_id"], "X-Role": "org_admin"})
        self.error(self.client.post(PATH.format(B), content=body, headers=headers), 401, "UNAUTHENTICATED")

    def test_expired_gateway_proof_and_cross_org_token_are_refused(self):
        body = json.dumps(self.lab.fixture).encode()
        path = PATH.format(B)
        for org in (B, A):
            headers = self.lab.headers("POST", path, body)
            token = ServiceTokenIssuer(self.lab.gateways[B], "org-b").issue(Principal("admin", org, "org_admin"), "admin")
            if org == B:
                claims = jwt.decode(token, options={"verify_signature": False})
                claims["iat"] -= 120
                claims["exp"] -= 120
                token = jwt.encode(claims, self.lab.gateways[B], algorithm="EdDSA")
            headers.update({"Authorization": "Bearer " + token, "Idempotency-Key": self.lab.fixture["operation_id"]})
            expected = (401, "UNAUTHENTICATED") if org == B else (403, "ACCESS_DENIED")
            self.error(self.client.post(path, content=body, headers=headers), *expected)

    def test_inactive_unknown_or_mismatched_registry_account(self):
        record = self.lab.registry.records[B]
        self.lab.registry.records[B] = replace(record, active=False)
        self.error(self.lab.publish(self.client), 403, "ORG_NOT_ACTIVE")
        self.lab.registry.records.pop(B)
        self.error(self.lab.publish(self.client), 403, "ORG_NOT_ACTIVE")
        self.lab.registry.records[B] = replace(record, publisher_account="0x" + "a" * 40)
        self.error(self.lab.publish(self.client), 403, "ACCESS_DENIED")
        self.lab.admissions.records.pop(B)
        self.error(self.lab.publish(self.client), 401, "SIGNATURE_INVALID")

    def test_dependency_failures_refuse_without_remote_error_details(self):
        secret = "sensitive-remote-error-value"
        self.lab.admissions.failure = RuntimeError(secret)
        response = self.lab.publish(self.client)
        self.error(response, 500, "INTERNAL")
        self.assertNotIn(secret, response.text)
        self.lab.admissions.failure = None
        self.lab.registry.failure = RuntimeError(secret)
        response = self.lab.publish(self.client)
        self.error(response, 503, "CHAIN_UNREACHABLE")
        self.assertNotIn(secret, response.text)

    def test_invalid_key_fixtures_are_refused(self):
        for path in (ROOT / "Docs/contracts/public-key-directory/fixtures/invalid").glob("*.json"):
            with self.subTest(fixture=path.name):
                self.error(self.lab.publish(self.client, json.loads(path.read_text())), 422, "VALIDATION_FAILED")

    def test_private_weak_ec_and_mixed_pem_material_never_enters_storage(self):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode()
        weak = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        wrong = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        for pem in (private_pem, weak, wrong, self.lab.fixture["public_key_pem"] + private_pem):
            self.error(self.lab.publish(self.client, dict(self.lab.fixture, public_key_pem=pem)), 422, "VALIDATION_FAILED")
        for file in Path(self.temporary.name).glob("directory.sqlite3*"):
            self.assertFalse(private_pem.encode() in file.read_bytes(), "Private material reached storage")

    def test_canonical_public_key_and_approved_candidate(self):
        data = dict(self.lab.fixture, public_key_pem=self.lab.fixture["public_key_pem"].replace("\n", "\r\n"))
        self.assertEqual(self.lab.publish(self.client, data).status_code, 201)
        entry = self.lab.read(self.client).json()
        self.assertNotIn("\r", entry["public_key_pem"])
        self.assertEqual(entry["fingerprint_sha256"], self.lab.fixture["fingerprint_sha256"])

    def test_valid_unapproved_rsa_is_rejected(self):
        pem = (ROOT / "Docs/contracts/v1/crypto/vectors/test-keys/org-A-enc-rsa3072.pub.pem").read_text()
        self.error(self.lab.publish(self.client, dict(self.lab.fixture, public_key_pem=pem,
            fingerprint_sha256=public_rsa(pem)[1])), 422, "VALIDATION_FAILED")

    def test_idempotence_requires_fresh_nonce_and_keeps_original_response(self):
        first = self.lab.publish(self.client)
        self.assertEqual(first.status_code, 201, first.text)
        self.lab.now += timedelta(seconds=2)
        again = self.lab.publish(self.client)
        self.assertEqual(again.status_code, 201, again.text)
        self.assertEqual(first.content, again.content)
        self.assertEqual(first.headers["location"], again.headers["location"])
        self.assertEqual(again.headers["idempotency-replayed"], "true")
        self.error(self.lab.publish(self.client, dict(self.lab.fixture, kid="different-kid")), 409, "IDEMPOTENCY_CONFLICT")
        data = dict(self.lab.fixture, operation_id="00000000-0000-4000-8000-000000000002")
        self.error(self.lab.publish(self.client, data), 409, "CONFLICT")

    def test_operation_header_bound_to_signed_body_and_duplicate_json_rejected(self):
        self.error(self.lab.publish(self.client, header="00000000-0000-4000-8000-000000000002"), 422, "VALIDATION_FAILED")
        body = json.dumps(self.lab.fixture).encode()[:-1] + b',"kid":"injected"}'
        headers = self.lab.headers("POST", PATH.format(B), body)
        headers["Idempotency-Key"] = self.lab.fixture["operation_id"]
        self.error(self.client.post(PATH.format(B), content=body, headers=headers), 422, "VALIDATION_FAILED")

    def test_restart_preserves_entry_operation_and_nonce_reservation(self):
        body = json.dumps(self.lab.fixture).encode()
        headers = self.lab.headers("POST", PATH.format(B), body)
        headers["Idempotency-Key"] = self.lab.fixture["operation_id"]
        first = self.client.post(PATH.format(B), content=body, headers=headers)
        self.assertEqual(first.status_code, 201)
        with self.lab.client(self.lab.application()) as restarted:
            self.error(restarted.post(PATH.format(B), content=body, headers=headers), 401, "REPLAY_DETECTED")
            self.assertEqual(self.lab.publish(restarted).content, first.content)
            self.assertEqual(self.lab.read(restarted).json(), first.json())

    def test_invalid_signature_does_not_reserve_nonce(self):
        path = PATH.format(B) + "/" + self.lab.fixture["kid"]
        headers = self.lab.headers("GET", path)
        good = dict(headers)
        headers["CTI-Share-Signature"] = "A" * 86
        self.error(self.client.get(path, headers=headers), 401, "SIGNATURE_INVALID")
        self.error(self.client.get(path, headers=good), 404, "NOT_FOUND")

    def test_suspension_or_changed_account_blocks_reads_and_cached_retries(self):
        self.lab.publish(self.client)
        old = self.lab.registry.records[B]
        self.lab.registry.records[B] = replace(old, active=False)
        self.error(self.lab.read(self.client), 403, "ORG_NOT_ACTIVE")
        self.error(self.lab.publish(self.client), 403, "ORG_NOT_ACTIVE")
        self.lab.registry.records[B] = replace(old, publisher_account="0x" + "f" * 40)
        self.error(self.lab.read(self.client), 403, "ACCESS_DENIED")
        self.lab.registry.records[B] = old
        self.assertEqual(self.lab.read(self.client).status_code, 200)
        self.lab.admissions.failure = RuntimeError()
        self.error(self.lab.publish(self.client), 500, "INTERNAL")

    def test_unknown_target_kid_and_rotation_methods(self):
        self.error(self.lab.read(self.client, target=D), 404, "NOT_FOUND")
        self.lab.publish(self.client)
        self.error(self.lab.read(self.client, kid="unknown-kid"), 404, "NOT_FOUND")
        for method in ("PUT", "PATCH", "DELETE"):
            response = self.client.request(method, PATH.format(B), json={})
            self.assertEqual(response.status_code, 404)

    def test_database_enforces_immutability_even_outside_api(self):
        self.lab.publish(self.client)
        with closing(sqlite3.connect(self.lab.settings.database)) as db:
            for statement in ("DELETE FROM directory_keys", "UPDATE directory_keys SET kid='other'",
                              "DELETE FROM directory_operations"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(statement)

    def test_request_size_limit(self):
        response = self.client.post(PATH.format(B), content=b"x" * 16385, headers={"Content-Type": "application/json"})
        self.error(response, 413, "PAYLOAD_TOO_LARGE")

    def test_legacy_pem_fingerprint_is_rejected_without_migration(self):
        data = dict(self.lab.fixture, fingerprint_sha256="0x" +
                    hashlib.sha256(self.lab.fixture["public_key_pem"].encode()).hexdigest())
        self.error(self.lab.publish(self.client, data), 422, "VALIDATION_FAILED")

    def test_storage_failure_does_not_skip_replay_protection(self):
        self.lab.settings.database.write_bytes(b"not a database")
        self.error(self.lab.publish(self.client), 500, "INTERNAL")

    def concurrent(self, jobs):
        barrier = threading.Barrier(len(jobs))
        def run(item):
            app, call = item
            with self.lab.client(app) as client:
                barrier.wait(timeout=10)
                return call(client)
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            return list(pool.map(run, jobs))

    def test_concurrent_same_operation_across_two_app_instances(self):
        other = self.lab.application()
        results = self.concurrent([(self.lab.app if i % 2 else other, lambda c: self.lab.publish(c)) for i in range(8)])
        self.assertEqual([r.status_code for r in results], [201] * 8, [r.text for r in results])
        self.assertEqual(len({r.content for r in results}), 1)
        with closing(sqlite3.connect(self.lab.settings.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM directory_keys").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM directory_operations").fetchone()[0], 1)

    def test_concurrent_different_operations_have_only_one_winner(self):
        other = dict(self.lab.fixture, operation_id="00000000-0000-4000-8000-000000000002", kid="other-key")
        results = self.concurrent([(self.lab.app, lambda c: self.lab.publish(c)),
                                  (self.lab.application(), lambda c: self.lab.publish(c, other))])
        self.assertEqual(sorted(r.status_code for r in results), [201, 409])
        self.assertEqual(next(r for r in results if r.status_code == 409).json()["code"], "CONFLICT")

    def test_concurrent_same_operation_different_bodies_conflict(self):
        other = dict(self.lab.fixture, kid="other-key")
        results = self.concurrent([(self.lab.app, lambda c: self.lab.publish(c)),
                                  (self.lab.application(), lambda c: self.lab.publish(c, other))])
        self.assertEqual(sorted(r.status_code for r in results), [201, 409])
        self.assertEqual(next(r for r in results if r.status_code == 409).json()["code"], "IDEMPOTENCY_CONFLICT")

    def test_concurrent_identical_nonce_is_consumed_once(self):
        self.lab.publish(self.client)
        path = PATH.format(B) + "/" + self.lab.fixture["kid"]
        headers = self.lab.headers("GET", path)
        results = self.concurrent([(self.lab.app, lambda c: c.get(path, headers=headers)),
                                  (self.lab.application(), lambda c: c.get(path, headers=headers))])
        self.assertEqual(sorted(r.status_code for r in results), [200, 401])
        self.assertEqual(next(r for r in results if r.status_code == 401).json()["code"], "REPLAY_DETECTED")

    def test_environment_factory_has_no_mock_fallback(self):
        app = create_app(self.lab.settings)
        with self.lab.client(app) as client:
            self.error(self.lab.publish(client), 401, "SIGNATURE_INVALID")
