"""Ephemeral identities and admission/registry doubles, exclusively for tests."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from ztc_auth import Principal, ServiceTokenIssuer
from ctishare_crypto import sign_request

from app.config import Settings
from app.directory.domain import ApprovedOrganization, RegistryOrganization, SigningKey, public_rsa
from app.main import create_app

ROOT = Path(__file__).resolve().parents[3]
A, B, C, D = ("0x" + ch * 64 for ch in "abcd")
PATH = "/api/v1/directory/organizations/{}/encryption-keys"


class FakeAdmissions:
    def __init__(self, records):
        self.records, self.failure = records, None

    def resolve(self, org_id):
        if self.failure:
            raise self.failure
        return self.records.get(org_id)


class FakeRegistry:
    def __init__(self, records):
        self.records, self.failure = records, None

    def resolve(self, org_id):
        if self.failure:
            raise self.failure
        return self.records.get(org_id)


class Lab:
    def __init__(self, directory):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.signers = {o: ed25519.Ed25519PrivateKey.generate() for o in (A, B, C)}
        self.gateways = {o: ed25519.Ed25519PrivateKey.generate() for o in (A, B, C)}
        self.pem = (ROOT / "Docs/contracts/public-key-directory/fixtures/declaration.json")
        self.fixture = json.loads(self.pem.read_text(encoding="utf-8"))
        records = {}
        for i, org in enumerate((A, B, C)):
            records[org] = ApprovedOrganization(org, "0x" + "abc"[i] * 40, "org-" + "abc"[i],
                self.fixture["public_key_pem"], (SigningKey("request-signing-v1", self.signers[org].public_key(),
                self.now - timedelta(days=1)),), self.gateways[org].public_key())
        self.admissions = FakeAdmissions(records)
        self.registry = FakeRegistry({o: RegistryOrganization(r.publisher_account, True) for o, r in records.items()})
        self.settings = Settings(D, Path(directory) / "directory.sqlite3")
        self.app = self.application()

    def application(self):
        return create_app(self.settings, admissions=self.admissions, registry=self.registry, clock=lambda: self.now)

    def client(self, app=None):
        return TestClient(app or self.app, base_url="https://directory.test", raise_server_exceptions=False)

    def headers(self, method, path, body=b"", *, caller=B, role="org_admin", nonce=None,
                date=None, signing_key=None, chain=None, recipient=None, gateway=None, audience="admin"):
        date = date or self.now.isoformat().replace("+00:00", "Z")
        nonce = nonce or secrets.token_urlsafe(16)
        fields = dict(chain_id=chain or self.settings.chain_id, org_id=caller, kid="request-signing-v1",
            recipient_org_id=recipient or D, method=method, target=path, body=body, date=date, nonce=nonce)
        signature = sign_request(signing_key or self.signers[caller], **fields)
        record = self.admissions.records.get(caller)
        slug = record.org_slug if record else "org-" + caller[2]
        token = ServiceTokenIssuer(gateway or self.gateways[caller], slug).issue(
            Principal("test-admin", caller, role), audience)
        return {"CTI-Share-Org": caller, "CTI-Share-Kid": fields["kid"], "CTI-Share-Date": date,
                "CTI-Share-Nonce": nonce, "CTI-Share-Content-SHA256": hashlib.sha256(body).hexdigest(),
                "CTI-Share-Signature": signature, "Authorization": "Bearer " + token,
                "Content-Type": "application/json"}

    def publish(self, client, data=None, *, target=B, caller=B, header=None, **auth):
        data = data if data is not None else self.fixture
        body = json.dumps(data).encode()
        path = PATH.format(target)
        headers = self.headers("POST", path, body, caller=caller, **auth)
        headers["Idempotency-Key"] = header or data.get("operation_id", "")
        return client.post(path, content=body, headers=headers)

    def read(self, client, *, target=B, caller=A, kid=None, **auth):
        path = PATH.format(target) + "/" + (kid or self.fixture["kid"])
        return client.get(path, headers=self.headers("GET", path, caller=caller, **auth))


def approved_document(lab, org=B):
    """Wire format from the real admission adapter, containing public material only."""
    record = lab.admissions.records[org]
    raw = lambda k: base64.urlsafe_b64encode(k.public_bytes(serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).decode().rstrip("=")
    return dict(schema_version=1, decision="approved", org_id=org, publisher_account=record.publisher_account,
        org_slug=record.org_slug, approved_encryption_public_key_pem=record.candidate_pem,
        request_signing_keys=[dict(kid=k.kid, alg="Ed25519", public_key=raw(k.key),
            not_before=k.not_before.isoformat().replace("+00:00", "Z")) for k in record.signing_keys],
        gateway_service_token_public_key=raw(record.gateway_key))
