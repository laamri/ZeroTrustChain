"""US-020 côté sharing : annuaire vérifié, état et publication de la clé de chiffrement de l'organisation."""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway

from app import directory as directory_mod
from app import main
from app.directory import (DirectoryConfig, DirectoryRefused, DirectoryUnavailable, HttpDirectory, OwnKey,
                           fingerprint, load_own_key)

_HERE = Path(__file__).resolve()
ROOT = _HERE.parents[3] if len(_HERE.parents) > 3 else None  # absent dans l'image
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x" + "b" * 64
ORG_D = "0x" + "d" * 64
NOW = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
OWN = rsa.generate_private_key(public_exponent=65537, key_size=3072)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=3072)


def pem(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def entry(org_id, key, **changes):
    data = {"org_id": org_id, "display_name": "Org " + org_id[2], "status": "active",
            "encryption_keys": [{"kid": "enc-v1", "alg": "RSA-OAEP-256", "modulus_bits": 3072,
                                 "public_key_pem": pem(key), "fingerprint_sha256": fingerprint(key.public_key()),
                                 "not_before": "2026-12-01T00:00:00Z"}]}
    data.update(changes)
    return data


def http_directory(tmp_path, handler, *, own_kid="org-a-enc-v1", own_key=OWN):
    signer = ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "signing.key").write_bytes(signer.private_bytes_raw())
    (tmp_path / "enc.pub.pem").write_text(pem(own_key))
    config = DirectoryConfig(url="https://admin-org-d:8444", coordinator_org_id=ORG_D, chain_id=1337, org_id=ORG_A,
                             signing_kid="request-signing-v1", signing_key_file=tmp_path / "signing.key",
                             ca_file=None, encryption_kid=own_kid, encryption_public_key_file=tmp_path / "enc.pub.pem")
    return HttpDirectory(config, clock=lambda: NOW, transport=httpx.MockTransport(handler)), signer


# ------------------------------------------------------------------ client de l'annuaire
def test_liste_filtree_sans_pem(tmp_path):
    listed = {"items": [entry(ORG_A, OWN), entry(ORG_B, OTHER),
                        entry("0x" + "c" * 64, OTHER, status="suspended"),
                        {"org_id": "pas-un-org-id"}],
              "signed_at": "2026-12-10T10:00:00Z"}
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(200, json=listed))
    result = directory.listing()
    assert [(i["org_id"], i["own"]) for i in result["items"]] == [(ORG_A, True), (ORG_B, False)]
    assert result["signed_at"] == "2026-12-10T10:00:00Z"
    assert "PUBLIC KEY" not in json.dumps(result)


def test_liste_non_conforme(tmp_path):
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(200, json={"items": "x"}))
    with pytest.raises(DirectoryUnavailable):
        directory.listing()


def test_publication_signee_et_deleguee(tmp_path):
    seen = {}

    def handler(request):
        seen["request"] = request
        body = json.loads(request.content)
        return httpx.Response(201, json=dict(org_id=ORG_A, kid=body["kid"], alg="RSA-OAEP-256", modulus_bits=3072,
                                             public_key_pem=body["public_key_pem"], publisher_account="0x" + "a" * 40,
                                             fingerprint_sha256=body["fingerprint_sha256"],
                                             not_before="2026-12-10T10:00:00Z"),
                              headers={"Idempotency-Replayed": "false"})

    directory, signer = http_directory(tmp_path, handler)
    operation = str(uuid.uuid4())
    published, replayed = directory.declare(operation, "jeton-delegation")
    request = seen["request"]
    target = f"/api/v1/directory/organizations/{ORG_A}/encryption-keys"
    assert request.method == "POST" and request.url.path == target
    assert request.headers["authorization"] == "Bearer jeton-delegation"
    assert request.headers["idempotency-key"] == operation
    body = json.loads(request.content)
    assert body == {"operation_id": operation, "kid": "org-a-enc-v1", "alg": "RSA-OAEP-256",
                    "public_key_pem": pem(OWN), "fingerprint_sha256": fingerprint(OWN.public_key())}
    fields = dict(chain_id=1337, org_id=ORG_A, kid="request-signing-v1", recipient_org_id=ORG_D, method="POST",
                  target=target, body=request.content, date=request.headers["cti-share-date"],
                  nonce=request.headers["cti-share-nonce"])
    signer.public_key().verify(base64.urlsafe_b64decode(request.headers["cti-share-signature"] + "=="),
                               directory_mod.signing_string(**fields))
    assert published["kid"] == "org-a-enc-v1" and replayed is False


def test_publication_reponse_incoherente(tmp_path):
    other = entry(ORG_A, OTHER)["encryption_keys"][0]
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(201, json=other))
    with pytest.raises(DirectoryUnavailable):
        directory.declare(str(uuid.uuid4()), "jeton")


@pytest.mark.parametrize("status, code", [(409, "CONFLICT"), (403, "ORG_NOT_ACTIVE"), (401, "SIGNATURE_INVALID")])
def test_refus_du_coordinateur(tmp_path, status, code):
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(status, json={"code": code}))
    with pytest.raises(DirectoryRefused) as caught:
        directory.declare(str(uuid.uuid4()), "jeton")
    assert caught.value.code == code


def test_etat_non_publie_puis_publie(tmp_path):
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(404, json={"code": "NOT_FOUND"}))
    assert directory.own_entry() is None
    published = {"fingerprint_sha256": fingerprint(OWN.public_key())}
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(200, json=published))
    assert directory.own_entry() == published


def test_coordinateur_en_panne(tmp_path):
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(503, json={"code": "CHAIN_UNREACHABLE"}))
    with pytest.raises(DirectoryUnavailable):
        directory.own_entry()


def test_cle_locale_non_conforme(tmp_path):
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "small.pem").write_text(pem(small))
    with pytest.raises(DirectoryUnavailable):
        load_own_key("enc-v1", tmp_path / "small.pem")
    with pytest.raises(DirectoryUnavailable):
        load_own_key(None, tmp_path / "small.pem")
    with pytest.raises(DirectoryUnavailable):
        load_own_key("enc-v1", tmp_path / "absent.pem")
    private = OWN.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    (tmp_path / "private.pem").write_bytes(private)
    with pytest.raises(DirectoryUnavailable):
        load_own_key("enc-v1", tmp_path / "private.pem")


# ------------------------------------------------------------------ routes
class FakeDirectory:
    def __init__(self):
        self.down = self.refused = None
        self.published = None
        self.delegations = []
        self.own = OwnKey("org-a-enc-v1", pem(OWN), fingerprint(OWN.public_key()))

    def _check(self):
        if self.down:
            raise DirectoryUnavailable("annuaire des clés injoignable")
        if self.refused:
            raise DirectoryRefused(*self.refused)

    def verify(self, org_id):
        raise AssertionError("non utilisé")

    def listing(self):
        self._check()
        return {"items": [{"org_id": ORG_B, "display_name": "Org B", "kid": "enc-v1",
                           "fingerprint_sha256": "0x" + "e" * 64, "own": False}],
                "signed_at": "2026-12-10T10:00:00Z"}

    def own_key(self):
        return self.own

    def own_entry(self):
        self._check()
        return self.published

    def declare(self, operation_id, delegation):
        self._check()
        self.delegations.append(delegation)
        self.published = {"org_id": ORG_A, "kid": self.own.kid, "fingerprint_sha256": self.own.fingerprint_sha256,
                          "publisher_account": "0x" + "a" * 40, "not_before": "2026-12-10T10:00:00Z"}
        return self.published, False


@pytest.fixture
def gateway(tmp_path):
    return FakeGateway(tmp_path / "gw", "org-a", ORG_A)


@pytest.fixture
def env(monkeypatch, tmp_path, gateway):
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    directory = FakeDirectory()
    return TestClient(main.create_app(cti=object(), directory=directory), raise_server_exceptions=False), directory


def call(env, gateway, method, path, role, **headers):
    all_headers = gateway.headers(role, "sharing", user_id=str(uuid.uuid4()))
    all_headers.update(headers)
    return env[0].request(method, path, headers=all_headers)


@pytest.mark.parametrize("role", ["reader", "contributor", "org_admin"])
def test_annuaire_lisible_par_les_membres(env, gateway, role):
    response = call(env, gateway, "GET", main.DIRECTORY_PATH, role)
    assert response.status_code == 200, response.text
    assert response.json()["items"][0]["org_id"] == ORG_B
    assert response.headers["cache-control"] == "no-store"


def test_annuaire_sans_jeton(env):
    assert env[0].get(main.DIRECTORY_PATH).status_code == 401


@pytest.mark.parametrize("role", ["reader", "contributor"])
def test_cle_reservee_a_l_admin(env, gateway, role):
    assert call(env, gateway, "GET", main.KEY_PATH, role).json()["code"] == "ROLE_FORBIDDEN"
    response = call(env, gateway, "POST", main.KEY_PATH, role, **{"Idempotency-Key": str(uuid.uuid4()),
                                                                    main.DELEGATION_HEADER: "jeton"})
    assert response.json()["code"] == "ROLE_FORBIDDEN"
    assert env[1].delegations == []


def test_parcours_admin(env, gateway):
    state = call(env, gateway, "GET", main.KEY_PATH, "org_admin").json()
    assert state["published"] is False and state["kid"] == "org-a-enc-v1"
    assert state["fingerprint_sha256"] == fingerprint(OWN.public_key()) and "PRIVATE" not in state["public_key_pem"]
    response = call(env, gateway, "POST", main.KEY_PATH, "org_admin",
                    **{"Idempotency-Key": str(uuid.uuid4()), main.DELEGATION_HEADER: "jeton-admin"})
    assert response.status_code == 201, response.text
    assert response.headers["idempotency-replayed"] == "false"
    assert env[1].delegations == ["jeton-admin"]
    state = call(env, gateway, "GET", main.KEY_PATH, "org_admin").json()
    assert state["published"] is True and state["publisher_account"] == "0x" + "a" * 40


def test_cle_publiee_differente(env, gateway):
    env[1].published = {"fingerprint_sha256": "0x" + "0" * 64}
    assert call(env, gateway, "GET", main.KEY_PATH, "org_admin").json()["code"] == "CONFLICT"


def test_publication_sans_cle_d_idempotence_ou_delegation(env, gateway):
    response = call(env, gateway, "POST", main.KEY_PATH, "org_admin", **{main.DELEGATION_HEADER: "jeton"})
    assert response.json()["code"] == "VALIDATION_FAILED"
    response = call(env, gateway, "POST", main.KEY_PATH, "org_admin", **{"Idempotency-Key": str(uuid.uuid4())})
    assert response.status_code == 500
    assert env[1].delegations == []


@pytest.mark.parametrize("refusal, status, code", [
    ((409, "CONFLICT"), 409, "CONFLICT"),
    ((403, "ORG_NOT_ACTIVE"), 403, "ORG_NOT_ACTIVE"),
    ((401, "SIGNATURE_INVALID"), 403, "ACCESS_DENIED"),
    ((418, "INCONNU"), 403, "ACCESS_DENIED"),
])
def test_refus_relayes(env, gateway, refusal, status, code):
    env[1].refused = refusal
    response = call(env, gateway, "POST", main.KEY_PATH, "org_admin",
                    **{"Idempotency-Key": str(uuid.uuid4()), main.DELEGATION_HEADER: "jeton"})
    assert response.status_code == status and response.json()["code"] == code


def test_annuaire_indisponible(env, gateway):
    env[1].down = True
    for method, path in (("GET", main.DIRECTORY_PATH), ("GET", main.KEY_PATH)):
        response = call(env, gateway, method, path, "org_admin")
        assert response.status_code == 503 and response.json()["code"] == "CHAIN_UNREACHABLE"
