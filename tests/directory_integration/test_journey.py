"""Real HTTPS Gateway -> HTTP local Sharing -> HTTPS Admin, with real admission persistence.

This suite deliberately uses a simulated chain. For real acceptance with existing US-005
keys and no test doubles, use scripts/e2e_directory_live.py. Live variables are rejected here.
"""
import base64
import concurrent.futures
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from eth_account import Account
from ctishare_crypto import public_key_fingerprint

from admission_support import AdmissionLab, FakeChain
from app.main import create_app
from tls_support import certificates, https_application

ROOT = Path(__file__).resolve().parents[2]
MEMBERSHIP = "/api/v1/admin/membership-requests"
KEY = "/api/v1/sharing/directory/encryption-key"


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class JourneyTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="directory-journey-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.processes = []
        self.addCleanup(self.stop_all)
        (self.root / "tls").mkdir()
        self.tls = certificates(self.root / "tls")
        self.context = ssl.create_default_context(cafile=str(self.tls / "ca.pem"))
        if any(os.environ.get(name) for name in ("ZTC_LIVE_RPC_URL", "ZTC_LIVE_MANIFEST_FILE", "ZTC_LIVE_GOVERNANCE_KEY_FILE")):
            self.fail("Use scripts/e2e_directory_live.py; this simulated suite cannot claim live acceptance")
        self.live = False
        self.lab = AdmissionLab(self.root / "admin")
        self.build_admin()

    def build_admin(self):
        self.lab.app = create_app(self.lab.settings, membership=self.lab.membership, registry=self.lab.registry,
            ledger=self.lab.ledger, chain=FakeChain())

    def stop_all(self):
        for process in reversed(self.processes):
            self.stop(process)

    def stop(self, process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def start(self, service, config, health):
        config_file = self.root / f"{service}-{config['port']}.json"
        config_file.write_text(json.dumps(config), encoding="utf-8")
        config_file.chmod(0o600)
        env = os.environ.copy()
        env["DATA_DIR"] = config["env"]["DATA_DIR"]
        process = subprocess.Popen([sys.executable, "-B", str(Path(__file__).with_name("worker.py")), service, str(config_file)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.processes.append(process)
        base = f"{'https' if service == 'gateway' else 'http'}://127.0.0.1:{config['port']}"
        with httpx.Client(verify=self.context, trust_env=False) as client:
            for _ in range(150):
                if process.poll() is not None:
                    self.fail(f"{service} stopped before readiness")
                try:
                    if client.get(base + health, timeout=0.5).status_code == 200:
                        return process
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)
        self.fail(f"{service} readiness timed out")

    def admission(self, client, n):
        account = Account.create()
        signer = ed25519.Ed25519PrivateKey.generate()
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        pem = rsa_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        signing = {"kid": f"req-existing-{n}", "alg": "Ed25519",
                   "public_key": base64.urlsafe_b64encode(signer.public_key().public_bytes_raw()).decode().rstrip("="),
                   "not_before": "2026-12-01T00:00:00Z"}
        encryption = {"kid": f"enc-existing-{n}", "alg": "RSA-OAEP-256", "public_key_pem": pem.decode(),
                      "fingerprint_sha256": public_key_fingerprint(rsa_key.public_key()), "not_before": signing["not_before"]}
        run = uuid.uuid4().hex
        dossier = dict(legal_name=f"Journey {run}", contact_email=f"{run}@journey.test", display_name=f"Journey {n}",
            exchange_endpoint=f"https://{run}.journey.test", encryption_key=encryption,
            request_signing_key=signing, publisher_account=account.address)
        created = client.post(MEMBERSHIP, json=dossier)
        self.assertEqual(created.status_code, 201, created.text)
        created = created.json()
        request_id = created["request_id"]
        tracking = {"Authorization": "Bearer " + created["tracking_token"]}
        challenge = client.post(f"{MEMBERSHIP}/{request_id}/account-challenge", headers=tracking).json()
        proof = client.post(f"{MEMBERSHIP}/{request_id}/account-proof", headers=tracking,
            json={"nonce": challenge["nonce"], "signature": self.lab.sign(account, challenge["message"])})
        self.assertEqual(proof.status_code, 200, proof.text)
        headers = {**self.lab.coordinator(), "Idempotency-Key": str(uuid.uuid4())}
        decision = client.patch(f"{MEMBERSHIP}/{request_id}", headers=headers, json=self.lab.approval(f"org-{n}"))
        self.assertEqual(decision.status_code, 202, decision.text)
        admission = decision.json()["admission"]
        org = admission["org_id"]
        if not self.live:
            self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=7)
            self.lab.register_on_chain(org, account.address)
        for _ in range(150):
            detail = client.get(f"{MEMBERSHIP}/{request_id}", headers=self.lab.coordinator()).json()
            if detail["status"] == "approved":
                break
            time.sleep(0.2)
        self.assertEqual(detail["status"], "approved")
        directory = self.root / f"org-{n}"
        directory.mkdir()
        provisioned_org = "0x" + secrets.token_hex(32)
        manifest = dict(schema_version=1, org_id=provisioned_org, keys={
            "encryption": {"kid": encryption["kid"], "alg": "RSA-OAEP-256", "modulus_bits": 3072,
                           "fingerprint_sha256": "0x" + hashlib.sha256(pem).hexdigest()},
            "request_signing": signing, "transaction": {"address": account.address}})
        (directory / "manifest.json").write_text(json.dumps(manifest))
        (directory / "identity.json").write_text(json.dumps(dict(org_id=org, org_slug=f"org-{n}",
            publisher_account=account.address, provisioned_org_id=provisioned_org)))
        (directory / "rsa.pub").write_bytes(pem)
        path = directory / "request.key"
        path.write_bytes(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        path.chmod(0o600)
        return dict(org=org, account=account.address, kid=encryption["kid"], directory=directory,
                    tx=detail["admission"].get("tx_hash"))

    def participant(self, admitted, admin_url):
        directory, org = admitted["directory"], admitted["org"]
        slug = directory.name
        sharing_port, gateway_port = free_port(), free_port()
        public = directory / "gateway-public" / "service-token-ed25519.pub"
        common = {"ORG_SLUG": slug, "ORG_ID": org, "APP_ENV": "test", "GATEWAY_PUBLIC_KEY_FILE": str(public)}
        sharing = {"port": sharing_port, "env": {**common, "DATA_DIR": str(directory / "sharing-data"),
            "DIRECTORY_URL": admin_url, "DIRECTORY_CA_FILE": str(self.tls / "ca.pem"),
            "DIRECTORY_COORDINATOR_ORG_ID": self.lab.settings.coordinator_org_id,
            "DIRECTORY_IDENTITY_FILE": str(directory / "identity.json"),
            "DIRECTORY_KEY_MANIFEST_FILE": str(directory / "manifest.json"),
            "DIRECTORY_RSA_PUBLIC_FILE": str(directory / "rsa.pub"),
            "DIRECTORY_REQUEST_SIGNING_KEY_FILE": str(directory / "request.key")}}
        password = secrets.token_urlsafe(24)
        gateway = {"port": gateway_port, "password": password, "tls_cert": str(self.tls / "server.pem"),
            "tls_key": str(self.tls / "server.key"), "env": {**common, "DATA_DIR": str(directory / "gateway-data"),
                "SERVICE_TOKEN_PUBLIC_DIR": str(public.parent), "SHARING_URL": f"http://127.0.0.1:{sharing_port}"}}
        sharing_process = self.start("sharing", sharing, "/internal/sharing/health")
        gateway_process = self.start("gateway", gateway, "/internal/gateway/health")
        key_pem = public.read_bytes()
        key = serialization.load_pem_public_key(key_pem)
        self.lab.app.state.gateway_enrollment.enroll(org_id=org, org_slug=slug, publisher_account=admitted["account"],
            public_pem=key_pem, verified_fingerprint="0x" + hashlib.sha256(key.public_bytes_raw()).hexdigest(),
            verified_source="Ephemeral test deployment pinned independently by harness", operator="integration-test")
        client = httpx.Client(base_url=f"https://127.0.0.1:{gateway_port}", verify=self.context, trust_env=False, timeout=25)
        self.addCleanup(client.close)
        self.assertEqual(client.post("/api/v1/auth/login", json={"username": "admin", "password": password}).status_code, 204)
        return dict(client=client, sharing=sharing, gateway=gateway, processes=[sharing_process, gateway_process])

    def set_active(self, admitted, active):
        self.lab.register_on_chain(admitted["org"], admitted["account"], active=active)

    def test_full_journey_cross_org_refusals_concurrent_retry_and_restart(self):
        with https_application(self.lab.app, self.tls) as admin_url:
            with httpx.Client(base_url=admin_url, verify=self.context, trust_env=False, timeout=20) as admin:
                a, b = self.admission(admin, "a"), self.admission(admin, "b")
            pa, pb = self.participant(a, admin_url), self.participant(b, admin_url)
            operation = str(uuid.uuid4())
            def publish(_):
                return pb["client"].post(KEY, json={"operation_id": operation}, headers={"Idempotency-Key": operation})
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                replies = list(pool.map(publish, range(4)))
            self.assertEqual([r.status_code for r in replies], [201] * 4, [r.status_code for r in replies])
            self.assertEqual(len({r.content for r in replies}), 1)
            saved = replies[0].json()
            target = f"/api/v1/sharing/directory/organizations/{b['org']}/encryption-keys/{b['kid']}"
            self.assertEqual(pa["client"].get(target).json(), saved)
            self.assertEqual(pa["client"].get(target + "-unknown").status_code, 404)
            # The current admin screen and listing use the same admitted identity as the original journey.
            screen_key = "/api/v1/sharing/encryption-key"
            screen_publish = pa["client"].post(screen_key, headers={"Idempotency-Key": str(uuid.uuid4())})
            self.assertEqual(screen_publish.status_code, 201, screen_publish.text)
            screen_state = pa["client"].get(screen_key)
            self.assertTrue(screen_state.json()["published"], screen_state.text)
            self.assertEqual(screen_state.json()["fingerprint_sha256"], screen_publish.json()["fingerprint_sha256"])
            listing = pa["client"].get("/api/v1/sharing/directory")
            self.assertEqual(listing.status_code, 200, listing.text)
            self.assertEqual({item["org_id"] for item in listing.json()["items"]}, {a["org"], b["org"]})
            other = str(uuid.uuid4())
            self.assertEqual(pb["client"].post(KEY, json={"operation_id": other}, headers={"Idempotency-Key": other}).status_code, 409)
            self.set_active(a, False)
            self.assertEqual(pa["client"].get(target).status_code, 403)
            self.set_active(a, True)
            self.set_active(b, False)
            self.assertEqual(pa["client"].get(target).status_code, 403)
            self.assertEqual(publish(0).status_code, 403)
            self.set_active(b, True)
            for participant in (pa, pb):
                for process in participant["processes"]:
                    self.stop(process)
        self.build_admin()
        with https_application(self.lab.app, self.tls) as new_admin_url:
            for participant in (pa, pb):
                participant["sharing"]["env"]["DIRECTORY_URL"] = new_admin_url
                self.start("sharing", participant["sharing"], "/internal/sharing/health")
                self.start("gateway", participant["gateway"], "/internal/gateway/health")
            # Existing cookie, signing key, admission, enrollment and directory data survive restarts.
            self.assertEqual(pa["client"].get(target).json(), saved)
            replay = publish(0)
            self.assertEqual(replay.status_code, 201, replay.text)
            self.assertEqual(replay.json(), saved)
            self.assertEqual(replay.headers["idempotency-replayed"], "true")
        evidence = os.environ.get("ZTC_DIRECTORY_EVIDENCE_FILE")
        if evidence:
            Path(evidence).write_text(json.dumps(dict(real_besu=self.live, organizations=[a["org"], b["org"]],
                admission_transactions=[a["tx"], b["tx"]], kid=saved["kid"], fingerprint_sha256=saved["fingerprint_sha256"],
                concurrent_requests=4, restart_verified=True, cross_org_read=True, inactive_refused=True), indent=2))
