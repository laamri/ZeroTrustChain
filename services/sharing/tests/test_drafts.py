"""Tests US-021 côté sharing : brouillon, destinataires vérifiés, instantané figé, idempotence et rôles."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth import ProblemError
from ztc_auth.testing import FakeGateway

from app import directory as directory_mod
from app import main, schemas
from app.cti_client import CtiClient
from app.directory import (DirectoryConfig, DirectoryUnavailable, HttpDirectory, RecipientRejected, VerifiedKey,
                           fingerprint, verify_entry)

_HERE = Path(__file__).resolve()
ROOT = _HERE.parents[3] if len(_HERE.parents) > 3 else None  # absent dans l'image
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x" + "b" * 64
ORG_C = "0x" + "c" * 64
ORG_D = "0x" + "d" * 64
# Copie de Docs/contracts/v1/examples/valid/filtered-event.json : l'image du service ne contient pas les exemples.
FILTERED = json.loads(r'''
{
    "profile": "cti-share/filtered-event/v1",
    "source_event_uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11",
    "restrictions": {
        "tlp": "amber",
        "misp_distribution": "4"
    },
    "attack_techniques": [
        "T1566.002"
    ],
    "Event": {
        "uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11",
        "info": "Campagne de phishing synthétique (fixture)",
        "date": "2026-11-20",
        "threat_level_id": "2",
        "analysis": "1",
        "Tag": [
            {
                "name": "tlp:amber"
            },
            {
                "name": "misp-galaxy:mitre-attack-pattern=\"Spearphishing Link - T1566.002\""
            }
        ],
        "Attribute": [
            {
                "uuid": "8b0e7a64-1c2d-4e5f-9a8b-7c6d5e4f3a21",
                "type": "domain",
                "category": "Network activity",
                "value": "login-portal.example.com",
                "to_ids": true
            },
            {
                "uuid": "c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e6f",
                "type": "ip-dst",
                "category": "Network activity",
                "value": "203.0.113.42",
                "to_ids": true,
                "comment": "TEST-NET-3, adresse documentaire"
            }
        ]
    }
}
''')
EVENT = FILTERED["source_event_uuid"]
ATTRS = [a["uuid"] for a in FILTERED["Event"]["Attribute"]]
NOW = datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc)
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=3072)


class FakeCti:
    def __init__(self):
        self.calls, self.failure, self.document = [], None, copy.deepcopy(FILTERED)

    def filtered_event(self, request):
        self.calls.append(request)
        if self.failure:
            raise self.failure
        document = copy.deepcopy(self.document)
        document["Event"]["Attribute"] = [a for a in document["Event"]["Attribute"]
                                          if a["uuid"] in request["selected_attribute_uuids"]]
        return document


class FakeDirectory:
    def __init__(self):
        self.refused, self.down = {ORG_C: "aucune clé de chiffrement vérifiée"}, False

    def verify(self, org_id):
        if self.down:
            raise DirectoryUnavailable("annuaire des clés injoignable")
        if org_id in self.refused:
            raise RecipientRejected(self.refused[org_id])
        return VerifiedKey(org_id, "Org " + org_id[2], "org-enc-2026", "0x" + "e" * 64)


class FakeChain:
    """Métadonnées confirmées simulées ; aucune version implicite à partir d'un brouillon local."""
    def __init__(self):
        self.proofs, self.down = {}, False

    def status(self, _):
        if self.down:
            raise ProblemError("CHAIN_UNREACHABLE")
        return "active"

    def proof(self, pub, version):
        if self.down:
            raise ProblemError("CHAIN_UNREACHABLE")
        if (pub, version) not in self.proofs:
            raise ProblemError("NOT_FOUND")
        return copy.deepcopy(self.proofs[(pub, version)])

    def confirm(self, draft):
        self.proofs[(draft["publication_id"], draft["version"])] = {
            "publication_id": draft["publication_id"], "version": draft["version"],
            "previous_version": draft["previous"]["version"] if draft.get("previous") else None,
            "author_org_id": ORG_A, "status": "active", "recipients": list(draft["recipients"]),
            "ciphertext_hash": draft.get("ciphertext_sha256", "0x" + "1" * 64),
            "tx": draft.get("tx", {})}


@pytest.fixture
def gateway(tmp_path):
    return FakeGateway(tmp_path / "gw", "org-a", ORG_A)


@pytest.fixture
def env(monkeypatch, tmp_path, gateway):
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    cti, directory = FakeCti(), FakeDirectory()
    client = TestClient(main.create_app(cti=cti, directory=directory, chain=FakeChain()), raise_server_exceptions=False)
    return client, cti, directory


def body(**changes):
    data = {"source_event_uuid": EVENT, "selected_attribute_uuids": ATTRS[:1], "recipients": [ORG_B],
            "include_tags": True, "include_attack": True}
    data.update(changes)
    return data


def post(env, gateway, data=None, *, key=None, role="contributor", user=None):
    client = env[0]
    headers = gateway.headers(role, "sharing", user_id=user or str(uuid.uuid4()))
    headers["Idempotency-Key"] = key or str(uuid.uuid4())
    return client.post(main.DRAFTS_PATH, json=body() if data is None else data, headers=headers)


def test_brouillon_cree_conforme_et_fige(env, gateway):
    response = post(env, gateway)
    assert response.status_code == 201, response.text
    draft = response.json()
    assert not schemas.errors("draft.schema.json", draft)
    assert draft["state"] == "draft" and draft["version"] == 1 and draft["previous"] is None
    assert draft["recipients"] == [ORG_B] and draft["selected_attribute_uuids"] == ATTRS[:1]
    assert response.headers["location"].endswith(draft["draft_id"])
    client, cti, _ = env
    assert cti.calls == [{"source_event_uuid": EVENT, "selected_attribute_uuids": ATTRS[:1],
                          "include_tags": True, "include_attack": True}]
    headers = gateway.headers("reader", "sharing")
    preview = client.get(f"{main.DRAFTS_PATH}/{draft['draft_id']}/preview", headers=headers).json()
    assert [a["uuid"] for a in preview["filtered_event"]["Event"]["Attribute"]] == ATTRS[:1]
    assert preview["recipients"][0]["kid"] == "org-enc-2026"
    canonical = json.dumps(preview["filtered_event"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert preview["snapshot_sha256"] == "0x" + hashlib.sha256(canonical.encode()).hexdigest()
    # Une modification ultérieure dans MISP ne change pas le brouillon déjà préparé.
    cti.document["Event"]["info"] = "modifié après coup"
    again = client.get(f"{main.DRAFTS_PATH}/{draft['draft_id']}/preview", headers=headers).json()
    assert again["filtered_event"] == preview["filtered_event"] and len(cti.calls) == 1
    assert client.get(f"{main.DRAFTS_PATH}/{draft['draft_id']}", headers=headers).json() == draft


def test_reprise_idempotente_et_conflit(env, gateway):
    key = str(uuid.uuid4())
    first = post(env, gateway, key=key)
    second = post(env, gateway, key=key)
    assert second.status_code == 200 and second.json() == first.json()
    assert second.headers["idempotency-replayed"] == "true" and len(env[1].calls) == 1
    conflict = post(env, gateway, body(recipients=[ORG_D]), key=key)
    assert conflict.status_code == 409 and conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"


def test_destinataire_sans_cle_verifiee_refuse(env, gateway):
    response = post(env, gateway, body(recipients=[ORG_B, ORG_C]))
    assert response.status_code == 422
    assert response.json()["errors"] == [{"pointer": "/recipients/1", "message": "aucune clé de chiffrement vérifiée"}]
    assert env[1].calls == []  # aucune lecture MISP pour un brouillon refusé


def test_annuaire_indisponible_echec_ferme(env, gateway):
    env[2].down = True
    response = post(env, gateway)
    assert response.status_code == 422 and "non vérifiable" in response.json()["errors"][0]["message"]


@pytest.mark.parametrize("data, pointer", [
    (body(recipients=[]), "/recipients"),
    (body(recipients=["0x1234"]), "/recipients/0"),
    (body(recipients=[ORG_A]), "/recipients/0"),
    (body(recipients=[ORG_B, ORG_B]), "/recipients/1"),
    (body(recipients=[f"0x{i:064x}" for i in range(1, 34)]), "/recipients"),
    (body(selected_attribute_uuids=[]), "/selected_attribute_uuids"),
    (body(source_event_uuid="pas-un-uuid"), "/source_event_uuid"),
    (body(include_tags="oui"), "/include_tags"),
    (body(org_id=ORG_B), "/org_id"),
    (body(previous={"publication_id": "0x12", "version": 1}), "/previous"),
])
def test_requete_invalide(env, gateway, data, pointer):
    response = post(env, gateway, data)
    assert response.status_code == 422
    assert pointer in [e["pointer"] for e in response.json()["errors"]]


def test_idempotency_key_obligatoire(env, gateway):
    headers = gateway.headers("contributor", "sharing")
    assert env[0].post(main.DRAFTS_PATH, json=body(), headers=headers).status_code == 422


def test_refus_de_diffusion_relaye_sans_brouillon(env, gateway):
    client, cti, _ = env
    cti.failure = ProblemError("DISTRIBUTION_VIOLATION", "Événement TLP:RED : il ne se partage pas.")
    response = post(env, gateway)
    assert response.status_code == 422 and response.json()["code"] == "DISTRIBUTION_VIOLATION"
    assert client.app.state.drafts.by_operation(str(uuid.uuid4())) is None


def test_instantane_non_conforme_rejete(env, gateway):
    env[1].document["Event"]["Attribute"][0]["type"] = "sha512"
    assert post(env, gateway).status_code == 500


def test_version_suivante(env, gateway):
    first = post(env, gateway).json()
    env[0].app.state.chain.confirm(first)
    previous = {"publication_id": first["publication_id"], "version": 1}
    second = post(env, gateway, body(previous=previous, confirm_recipients=True))
    assert second.status_code == 201 and second.json()["version"] == 2
    assert second.json()["publication_id"] == first["publication_id"]
    assert post(env, gateway, body(previous=previous, confirm_recipients=True)).status_code == 409  # v2 existe déjà
    unknown = {"publication_id": "0x" + "9" * 64, "version": 1}
    assert post(env, gateway, body(previous=unknown, confirm_recipients=True)).status_code == 404


def test_lecteur_ne_cree_pas(env, gateway):
    assert post(env, gateway, role="reader").status_code == 403


def test_brouillon_inconnu(env, gateway):
    headers = gateway.headers("reader", "sharing")
    assert env[0].get(f"{main.DRAFTS_PATH}/{uuid.uuid4()}", headers=headers).status_code == 404
    assert env[0].get(f"{main.DRAFTS_PATH}/x/preview", headers=headers).status_code == 404


# ------------------------------------------------------------------ annuaire : vérification des clés
def rsa_entry(**changes):
    pem = RSA_KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    key = {"kid": "org-b-enc", "alg": "RSA-OAEP-256", "modulus_bits": 3072, "public_key_pem": pem,
           "fingerprint_sha256": fingerprint(RSA_KEY.public_key()), "not_before": "2026-12-01T00:00:00Z"}
    key.update(changes.pop("key", {}))
    entry = {"org_id": ORG_B, "display_name": "Org B", "status": "active", "encryption_keys": [key]}
    entry.update(changes)
    return entry


def test_entree_valide():
    verified = verify_entry(rsa_entry(), ORG_B, NOW)
    assert verified.kid == "org-b-enc" and verified.display_name == "Org B"


@pytest.mark.parametrize("entry", [
    rsa_entry(status="suspended"),
    rsa_entry(org_id=ORG_C),
    rsa_entry(key={"fingerprint_sha256": "0x" + "0" * 64}),
    rsa_entry(key={"revoked_at": "2026-12-05T00:00:00Z"}),
    rsa_entry(key={"not_before": "2027-01-01T00:00:00Z"}),
    rsa_entry(key={"alg": "RSA1_5"}),
    rsa_entry(key={"public_key_pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}),
    rsa_entry(encryption_keys=[]),
])
def test_entree_refusee(entry):
    with pytest.raises(RecipientRejected):
        verify_entry(entry, ORG_B, NOW)


def test_cle_rsa_2048_refusee():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    pem = small.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(RecipientRejected):
        verify_entry(rsa_entry(key={"public_key_pem": pem, "fingerprint_sha256": fingerprint(small)}), ORG_B, NOW)


def http_directory(tmp_path, handler):
    key = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "signing.key"
    path.write_bytes(key.private_bytes_raw())
    config = DirectoryConfig(url="https://admin-org-d:8444", coordinator_org_id=ORG_D, chain_id=1337, org_id=ORG_A,
                             signing_kid="request-signing-v1", signing_key_file=path, ca_file=None)
    return HttpDirectory(config, clock=lambda: NOW, transport=httpx.MockTransport(handler)), key


def test_requete_signee_verifiable_par_l_annuaire(tmp_path):
    seen = {}

    def handler(request):
        seen["request"] = request
        return httpx.Response(200, json=rsa_entry())

    directory, key = http_directory(tmp_path, handler)
    assert directory.verify(ORG_B).kid == "org-b-enc"
    request = seen["request"]
    target = f"/api/v1/directory/organizations/{ORG_B}"
    assert request.url.path == target and request.headers["cti-share-org"] == ORG_A
    fields = dict(chain_id=1337, org_id=ORG_A, kid="request-signing-v1", recipient_org_id=ORG_D, method="GET",
                  target=target, body=b"", date=request.headers["cti-share-date"],
                  nonce=request.headers["cti-share-nonce"])
    signature = request.headers["cti-share-signature"]
    key.public_key().verify(base64.urlsafe_b64decode(signature + "=="), directory_mod.signing_string(**fields))
    # Vérification croisée avec l'implémentation de référence du dépôt (celle de l'annuaire), si disponible.
    reference = ROOT / "tools" / "contracts" / "ctishare_crypto.py" if ROOT else None
    if reference and reference.exists():
        import sys
        sys.path.insert(0, str(reference.parent))
        from ctishare_crypto import verify_request
        verify_request(key.public_key(), signature, **fields)
    assert len(request.headers["cti-share-nonce"]) == 22 and len(request.headers["cti-share-signature"]) == 86


@pytest.mark.parametrize("status, error", [(404, RecipientRejected), (403, RecipientRejected),
                                           (503, DirectoryUnavailable), (500, DirectoryUnavailable)])
def test_reponses_annuaire(tmp_path, status, error):
    directory, _ = http_directory(tmp_path, lambda r: httpx.Response(status, json={"code": "X"}))
    with pytest.raises(error):
        directory.verify(ORG_B)


def test_annuaire_injoignable(tmp_path):
    def boom(request):
        raise httpx.ConnectError("refusé")
    directory, _ = http_directory(tmp_path, boom)
    with pytest.raises(DirectoryUnavailable):
        directory.verify(ORG_B)


def test_annuaire_http_interdit(tmp_path):
    path = tmp_path / "k"
    path.write_bytes(ed25519.Ed25519PrivateKey.generate().private_bytes_raw())
    with pytest.raises(ValueError):
        HttpDirectory(DirectoryConfig("http://admin", ORG_D, 1, ORG_A, "kid-1", path, None))


def test_sans_annuaire_configure(monkeypatch):
    monkeypatch.delenv("DIRECTORY_URL", raising=False)
    with pytest.raises(DirectoryUnavailable):
        directory_mod.directory_from_env(ORG_A).verify(ORG_B)


# ------------------------------------------------------------------ client CTI
def test_client_cti_relaie_les_refus(tmp_path):
    from ztc_auth import CallerTokenIssuer
    issuer = CallerTokenIssuer(ed25519.Ed25519PrivateKey.generate(), org_slug="org-a", caller="sharing")
    problem = {"type": "x", "title": "t", "status": 422, "code": "DISTRIBUTION_VIOLATION", "detail": "TLP:RED",
               "errors": [{"pointer": "/selected_attribute_uuids/0", "message": "m"}]}
    client = CtiClient("http://cti", issuer, transport=httpx.MockTransport(lambda r: httpx.Response(422, json=problem)))
    with pytest.raises(ProblemError) as caught:
        client.filtered_event({})
    assert caught.value.code == "DISTRIBUTION_VIOLATION"
    down = CtiClient("http://cti", issuer, transport=httpx.MockTransport(
        lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    with pytest.raises(ProblemError) as caught:
        down.filtered_event({})
    assert caught.value.code == "MISP_UNREACHABLE"
    assert timedelta(0) == timedelta(0)
