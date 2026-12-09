"""Environnement de test des demandes d'adhésion : clés jetables, horloge contrôlée, passerelle D simulée."""
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from ztc_auth import Principal, ServiceTokenIssuer

from app.config import Settings
from app.main import create_app
from app.membership.config import MembershipSettings
from support import D, ROOT, FakeAdmissions, FakeRegistry

BASE = "/api/v1/admin/membership-requests"
FIXTURE = json.loads((ROOT / "Docs/contracts/public-key-directory/fixtures/declaration.json").read_text(encoding="utf-8"))


def raw_ed25519():
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    return base64.urlsafe_b64encode(key.public_bytes(serialization.Encoding.Raw,
                                                     serialization.PublicFormat.Raw)).decode().rstrip("=")


def application(n=1, **overrides):
    """Demande valide n°n : chaque champ unique dépend de n."""
    body = {
        "legal_name": f"Entreprise Exemple {n} SAS",
        "contact_email": f"securite{n}@exemple{n}.test",
        "display_name": f"Exemple {n}",
        "exchange_endpoint": f"https://exchange.exemple{n}.test",
        "encryption_key": {"kid": f"exemple{n}-enc-v1", "alg": "RSA-OAEP-256",
                           "public_key_pem": FIXTURE["public_key_pem"],
                           "fingerprint_sha256": FIXTURE["fingerprint_sha256"],
                           "not_before": "2026-12-01T00:00:00Z"},
        "request_signing_key": {"kid": f"exemple{n}-sig-v1", "alg": "Ed25519", "public_key": raw_ed25519(),
                                "not_before": "2026-12-01T00:00:00Z"},
        "publisher_account": "0x" + f"{n:040x}",
    }
    body.update(overrides)
    return body


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


class MembershipLab:
    def __init__(self, directory, *, registry=None, ledger=None, chain=None, **settings):
        directory = Path(directory)
        self.clock = Clock()
        self.gateway = ed25519.Ed25519PrivateKey.generate()
        key_file = directory / "gateway-pub" / "service-token-ed25519.pub"
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_bytes(self.gateway.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.membership = MembershipSettings(database=directory / "membership.sqlite3",
                                             gateway_public_key_file=key_file, **settings)
        self.settings = Settings(D, directory / "directory.sqlite3")
        self.registry = registry if registry is not None else FakeRegistry({})
        self.app = create_app(self.settings, admissions=FakeAdmissions({}), registry=self.registry,
                              clock=self.clock, membership=self.membership, ledger=ledger, chain=chain)

    def client(self):
        return TestClient(self.app, base_url="https://consortium.test", raise_server_exceptions=False)

    def coordinator(self, role="coordinator", *, org_id=D, slug="org-d", key=None, audience="admin"):
        token = ServiceTokenIssuer(key or self.gateway, slug).issue(Principal(str(uuid.uuid4()), org_id, role),
                                                                    audience)
        return {"Authorization": "Bearer " + token}

    @staticmethod
    def submit(client, body=None):
        return client.post(BASE, json=body if body is not None else application())

    @staticmethod
    def follow(client, request_id, token):
        return client.get(f"{BASE}/{request_id}/status", headers={"Authorization": f"Bearer {token}"})
