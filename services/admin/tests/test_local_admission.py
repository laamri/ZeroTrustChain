"""US-014 -> US-015 -> real local admission adapter -> US-020 (chain doubles confined to tests)."""
import base64
import concurrent.futures
from datetime import timedelta
import hashlib
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import secrets
import sqlite3
import tempfile
import unittest
import uuid
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from ctishare_crypto import sign_request
from ztc_auth import Principal, ProblemError, ServiceTokenIssuer

from admission_support import AdmissionLab
from app.directory.adapters import LocalAdmissionSource
from app.directory.store import DirectoryStore
from membership_support import FIXTURE


class LocalAdmissionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab = AdmissionLab(self.temp.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)
        self.service = self.lab.app.state.directory
        self.service.admissions = LocalAdmissionSource(self.lab.app.state.membership, self.service.store)
        self.signer = ed25519.Ed25519PrivateKey.generate()
        self.gateway = ed25519.Ed25519PrivateKey.generate()

    def ready(self):
        signing = {"kid": "request-existing-kid", "alg": "Ed25519", "not_before": "2026-12-01T00:00:00Z",
                   "public_key": base64.urlsafe_b64encode(self.signer.public_key().public_bytes_raw()).decode().rstrip("=")}
        request_id, token, account = self.lab.applicant(self.client, request_signing_key=signing)
        self.assertEqual(self.lab.prove(self.client, request_id, token, account).status_code, 200)
        result = self.lab.decide(self.client, request_id, self.lab.approval()).json()
        admission = result["admission"]
        self.org = admission["org_id"]
        self.account = account.address.lower()
        self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=7)
        self.lab.register_on_chain(self.org, account.address)
        self.assertEqual(self.lab.detail(self.client, request_id).json()["status"], "approved")

    def enroll(self, **overrides):
        values = dict(org_id=self.org, org_slug="org-e", publisher_account=self.account,
            public_pem=self.gateway.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
            verified_fingerprint="0x" + hashlib.sha256(self.gateway.public_key().public_bytes_raw()).hexdigest(),
            verified_source="Operator checked deployment public key through independent channel", operator="test-operator")
        values.update(overrides)
        return self.lab.app.state.gateway_enrollment.enroll(**values)

    def headers(self, method, target, body=b"", *, role="org_admin", caller=None, nonce=None):
        org = caller or self.org
        nonce = nonce or secrets.token_urlsafe(16)
        date = self.lab.clock().isoformat().replace("+00:00", "Z")
        signature = sign_request(self.signer, chain_id=20261, org_id=org, kid="request-existing-kid",
            recipient_org_id=self.lab.settings.coordinator_org_id, method=method, target=target,
            body=body, date=date, nonce=nonce)
        token = ServiceTokenIssuer(self.gateway, "org-e").issue(Principal("admin", org, role), "admin")
        return {"CTI-Share-Org": org, "CTI-Share-Kid": "request-existing-kid", "CTI-Share-Date": date,
            "CTI-Share-Nonce": nonce, "CTI-Share-Content-SHA256": hashlib.sha256(body).hexdigest(),
            "CTI-Share-Signature": signature, "Authorization": "Bearer " + token, "Content-Type": "application/json"}

    def test_admission_enrollment_publication_restart_and_current_registry(self):
        self.ready()
        with self.assertRaises(ProblemError):
            self.service.admissions.resolve(self.org)
        record, replay = self.enroll()
        self.assertFalse(replay)
        self.assertTrue(self.enroll()[1])
        self.assertEqual(self.service.admissions.resolve(self.org).publisher_account, self.account)
        data = {**FIXTURE, "operation_id": str(uuid.uuid4()), "kid": "enc-existing-kid"}
        body = json.dumps(data).encode()
        path = f"/api/v1/directory/organizations/{self.org}/encryption-keys"
        headers = self.headers("POST", path, body)
        headers["Idempotency-Key"] = data["operation_id"]
        created = self.client.post(path, content=body, headers=headers)
        self.assertEqual(created.status_code, 201, created.text)
        read_path = path + "/enc-existing-kid"
        self.assertEqual(self.client.get(read_path, headers=self.headers("GET", read_path)).json(), created.json())
        reopened = DirectoryStore(self.lab.settings.database)
        self.assertEqual(reopened.gateway_enrollment(self.org), record)
        self.assertEqual(reopened.read(self.org, data["kid"]), created.json())
        self.assertEqual(self.client.post(path, content=body, headers=headers).json()["code"], "REPLAY_DETECTED")
        self.lab.register_on_chain(self.org, self.account, active=False)
        self.assertEqual(self.client.get(read_path, headers=self.headers("GET", read_path)).json()["code"], "ORG_NOT_ACTIVE")
        with self.assertRaises(ProblemError):
            self.enroll()

    def test_enrollment_rejects_unverified_mismatched_and_reused_keys(self):
        self.ready()
        bad = [{"verified_source": ""}, {"operator": ""}, {"verified_fingerprint": "0x" + "00" * 32},
               {"org_slug": "org-b"}, {"publisher_account": "0x" + "ab" * 20},
               {"org_id": "0x" + "aa" * 32}, {"public_pem": b"not a key"},
               {"public_pem": self.gateway.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())},
               {"public_pem": self.signer.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
                "verified_fingerprint": "0x" + hashlib.sha256(self.signer.public_key().public_bytes_raw()).hexdigest()}]
        for values in bad:
            with self.subTest(fields=tuple(values)), self.assertRaises(ProblemError):
                self.enroll(**values)
        self.assertIsNone(self.service.store.gateway_enrollment(self.org))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.enroll(), range(4)))
        self.assertEqual(sum(not replay for _, replay in results), 1)
        with self.assertRaises(ProblemError) as reused:
            self.service.store.enroll_gateway({**results[0][0], "org_id": "0x" + "bb" * 32})
        self.assertEqual(reused.exception.code, "CONFLICT")
        self.gateway = ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(ProblemError) as caught:
            self.enroll()
        self.assertEqual(caught.exception.code, "CONFLICT")
        with self.service.store.connection() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM directory_gateway_audit").fetchone()[0], 1)
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM directory_gateway_enrollments")

    def test_factory_defaults_to_local_source_and_unknown_admission_is_not_trusted(self):
        from app.main import create_app
        app = create_app(self.lab.settings, registry=self.lab.registry, membership=self.lab.membership)
        self.assertIsInstance(app.state.directory.admissions, LocalAdmissionSource)
        self.assertIsNone(app.state.directory.admissions.resolve("0x" + "00" * 32))

    def test_cli_requires_independent_provenance_attestation_and_sanitizes_output(self):
        from app.directory.enrollment_cli import main
        self.ready()
        path = self.service.store.path.parent / "verified-gateway.pub"
        path.write_bytes(self.gateway.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        argv = ["enroll", "--org-id", self.org, "--org-slug", "org-e", "--publisher-account", self.account,
            "--public-key-file", str(path), "--verified-fingerprint",
            "0x" + hashlib.sha256(self.gateway.public_key().public_bytes_raw()).hexdigest(),
            "--verified-source", "Independent operator verification", "--operator", "test-operator"]
        with patch("sys.argv", argv), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as missing:
            main()
        self.assertEqual(missing.exception.code, 2)
        self.assertIsNone(self.service.store.gateway_enrollment(self.org))
        output = io.StringIO()
        with patch("sys.argv", argv + ["--acknowledge-verified-provenance"]), \
                patch("app.main.create_app", return_value=self.lab.app), redirect_stdout(output):
            self.assertEqual(main(), 0)
        self.assertIn(self.org, output.getvalue())
        self.assertNotIn("BEGIN", output.getvalue())
        self.assertNotIn(str(path), output.getvalue())
        self.assertEqual(self.service.store.gateway_enrollment(self.org)["operator"], "test-operator")
