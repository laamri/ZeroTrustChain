"""Tests US-031 : récupérer, vérifier et prévisualiser un paquet reçu.

Le service testé est celui de A (destinataire). B est le producteur : son API d'échange est simulée par un
transport httpx qui **vérifie réellement** les requêtes signées (ztc_auth.exchange). Paquet, enveloppes,
trousseau et déchiffrement sont réels (US-022/023) ; registre et annuaire simulés.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth import ProblemError
from ztc_auth.exchange import ExchangeAuthenticator, NonceStore
from ztc_auth.testing import FakeGateway

from app import envelopes, main, packets
from app.directory import DirectoryUnavailable, RecipientRejected, VerifiedKey, fingerprint
from app.receptions import RequestSigner
from tests.test_drafts import FILTERED, ORG_A, ORG_B, ORG_C, ROOT

PUB = "0x" + "42" * 32
OTHER_PUB = "0x" + "43" * 32
TX = "0x" + "ab" * 32
ENDPOINT = "https://exchange.org-b.lab.local"
RSA = {org: rsa.generate_private_key(public_exponent=65537, key_size=3072) for org in (ORG_A, ORG_B, ORG_C)}
SIGNING_A = ed25519.Ed25519PrivateKey.generate()
OP = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"


def verified(org):
    public = RSA[org].public_key()
    return VerifiedKey(org, "Org", f"{org[2]}-enc-2026", fingerprint(public), public)


def seal(pub=PUB, version=1, recipients=(ORG_A,), content=FILTERED):
    context = packets.PacketContext(pub, version, ORG_B)
    sealed = packets.prepare({"schema": "cti-share/plaintext/v1", "publication_id": pub, "version": version,
                              "producer_org_id": ORG_B, "content": content}, context)
    wrapped = envelopes.wrap_for_draft(sealed.key, context, draft_recipients=list(recipients),
                                       recipient_keys={r: verified(r) for r in recipients}, producer_key=verified(ORG_B))
    return sealed, {e.org_id: e.manifest_entry() for e in wrapped}


class Producer:
    """API d'échange de B : vérifie la signature de A puis sert ce qu'on lui donne."""

    def __init__(self, tmp_path):
        class Keys:
            def key(self, org_id, kid, now):
                return SIGNING_A.public_key() if (org_id, kid) == (ORG_A, "a-sig-2026") else None

        class Registry:
            def status(self, org_id):
                return "active"

        self.auth = ExchangeAuthenticator(chain_id=20261, self_org_id=ORG_B, keys=Keys(), registry=Registry(),
                                          nonces=NonceStore(tmp_path / "producer-nonces.sqlite3"))
        self.blob, self.envelope, self.status, self.down, self.requests = b"", {}, 200, False, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("producteur injoignable")
        target = request.url.raw_path.decode()
        caller = self.auth.verify("GET", target, request.headers, b"")  # lève si signature invalide
        assert caller.org_id == ORG_A and str(request.url).startswith(ENDPOINT)
        self.requests.append(target)
        if self.status != 200:
            return httpx.Response(self.status, json={"code": {403: "ACCESS_DENIED", 410: "PACKAGE_UNAVAILABLE",
                                                               401: "ORG_NOT_ACTIVE"}.get(self.status, "INTERNAL")})
        if target.endswith("/package"):
            return httpx.Response(200, content=self.blob, headers={"Content-Type": "application/octet-stream"})
        return httpx.Response(200, json=self.envelope)


class Chain:
    def __init__(self):
        self.proofs, self.down = {}, False

    def proof(self, publication_id, version):
        if self.down:
            raise ProblemError("CHAIN_UNREACHABLE")
        if (publication_id, version) not in self.proofs:
            raise ProblemError("NOT_FOUND")
        return self.proofs[(publication_id, version)]

    def status(self, org_id):
        return "active"


class Directory:
    def __init__(self):
        self.down = False

    def entry(self, org_id):
        if self.down:
            raise DirectoryUnavailable("injoignable")
        if org_id != ORG_B:
            raise RecipientRejected("absente")
        return {"org_id": ORG_B, "display_name": "Organisation B", "exchange_endpoint": ENDPOINT, "status": "active"}

    def request_signer(self):
        return RequestSigner(ORG_A, "a-sig-2026", SIGNING_A, 20261)


@pytest.fixture
def app(monkeypatch, tmp_path):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    producer = Producer(tmp_path)
    ring = envelopes.KeyRing(ORG_A, {f"{ORG_A[2]}-enc-2026": RSA[ORG_A]})
    application = main.create_app(directory=Directory(), chain=Chain(), exchange_transport=httpx.MockTransport(producer),
                                  keyring=lambda: ring)
    application.state.gateway, application.state.producer = gateway, producer
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def offer(app, *, sealed=None, envelope=None, pub=PUB, version=1, recipients=(ORG_A,), status="active", digest=None):
    """B publie : preuve confirmée dans le registre, paquet et enveloppe servis par son API d'échange."""
    if sealed is None:
        sealed, envs = seal(pub, version, recipients)
        envelope = envelope if envelope is not None else envs.get(ORG_A)
    app.state.chain.proofs[(pub, version)] = {
        "publication_id": pub, "version": version, "previous_version": None, "author_org_id": ORG_B,
        "author_account": "0x" + "1" * 40, "ciphertext_hash": digest or sealed.ciphertext_sha256,
        "recipients": list(recipients), "status": status,
        "tx": {"tx_hash": TX, "block_number": 9, "confirmed_at": "2026-12-10T12:00:00Z"},
        "recorded_at": "2026-12-10T12:00:00Z"}
    app.state.producer.blob, app.state.producer.envelope = sealed.blob, envelope
    return sealed


def start(app, client, role="contributor", op=OP, pub=PUB, version=1, **extra):
    return client.post(main.RECEPTIONS_PATH, json={"publication_id": pub, "version": version, **extra},
                       headers={**app.state.gateway.headers(role, "sharing"), "Idempotency-Key": op})


def read(app, client, path, role="reader"):
    return client.get(path, headers=app.state.gateway.headers(role, "sharing"))


# ------------------------------------------------------------------ CA1 : paquet correct
def test_paquet_correct_previsualise_le_snapshot_du_producteur(app, client):
    sealed = offer(app)
    r = start(app, client)
    assert r.status_code == 202, r.text
    task = r.json()
    assert task["state"] == "verified" and task["producer_org_id"] == ORG_B
    assert task["verification"] == {"expected_sha256": sealed.ciphertext_sha256,
                                    "computed_sha256": sealed.ciphertext_sha256, "match": True}
    assert r.headers["location"].endswith(task["import_id"]) and r.headers["idempotency-replayed"] == "false"
    assert app.state.producer.requests == [f"/exchange/v1/publications/{PUB}/versions/1/package",
                                           f"/exchange/v1/publications/{PUB}/versions/1/key-envelope"]
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}").json() == task
    preview = read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}/preview")
    assert preview.status_code == 200, preview.text
    data = preview.json()
    assert data["provenance"]["producer_org_id"] == ORG_B and data["provenance"]["producer_name"] == "Organisation B"
    assert data["provenance"]["tx_hash"] == TX and data["integrity"]["match"] is True
    assert "ne confirme pas" in data["integrity"]["note"]  # intégrité ≠ menace confirmée
    assert data["restrictions"] == FILTERED["restrictions"]
    assert data["announced"]["attack_techniques"] == FILTERED["attack_techniques"]
    assert data["content"]["info"] == FILTERED["Event"]["info"]
    assert [a["value"] for a in data["content"]["attributes"]] == [a["value"] for a in FILTERED["Event"]["Attribute"]]
    assert preview.headers["cache-control"] == "no-store"


def test_reprise_idempotente_et_conflit(app, client):
    offer(app)
    first = start(app, client).json()
    again = start(app, client)
    assert again.json() == first and again.headers["idempotency-replayed"] == "true"
    assert len(app.state.producer.requests) == 2  # pas de nouvelle récupération
    conflict = start(app, client, version=2)
    assert conflict.status_code == 409 and conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"


def test_clair_jamais_conserve_sur_disque(app, client, tmp_path):
    offer(app)
    task = start(app, client).json()
    stored = b"".join(p.read_bytes() for p in (tmp_path / "data").rglob("*") if p.is_file())
    assert b"login-portal.example.com" not in stored and task["state"] == "verified"


# ------------------------------------------------------------------ CA2 : altération, autre paquet, mauvaise version
def _rejected(r, code):
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["state"] == "rejected" and body["rejection"]["code"] == code, body
    return body


def test_octet_altere_refuse_avant_dechiffrement(app, client):
    sealed = offer(app)
    tampered = bytearray(sealed.blob)
    tampered[-5] ^= 0x01
    app.state.producer.blob = bytes(tampered)
    body = _rejected(start(app, client), "HASH_MISMATCH")
    assert body["verification"]["match"] is False and body["verification"]["expected_sha256"] == sealed.ciphertext_sha256
    preview = read(app, client, f"{main.RECEPTIONS_PATH}/{body['import_id']}/preview")
    assert preview.status_code == 409 and "login-portal" not in preview.text


def test_autre_paquet_refuse(app, client):
    offer(app)
    other, _ = seal(OTHER_PUB)
    app.state.producer.blob = other.blob
    _rejected(start(app, client), "HASH_MISMATCH")


def test_mauvaise_version_refusee(app, client):
    offer(app, version=2)
    v1, _ = seal(PUB, 1)
    app.state.producer.blob = v1.blob  # le producteur sert la v1 pour une demande de v2
    _rejected(start(app, client, version=2), "HASH_MISMATCH")


# ------------------------------------------------------------------ CA3 : enveloppe, contexte, format
def test_enveloppe_d_une_autre_organisation(app, client):
    sealed, envs = seal(recipients=(ORG_A, ORG_C))
    offer(app, sealed=sealed, envelope=envs[ORG_C], recipients=(ORG_A, ORG_C))
    _rejected(start(app, client), "DECRYPT_FAILED")


def test_enveloppe_incompatible_avec_nos_cles(app, client):
    sealed, envs = seal()
    forged = dict(envs[ORG_A], wrapped_key=base64.urlsafe_b64encode(bytes(384)).decode().rstrip("="))
    offer(app, sealed=sealed, envelope=forged)
    _rejected(start(app, client), "DECRYPT_FAILED")
    sealed2, envs2 = seal()
    offer(app, sealed=sealed2, envelope=dict(envs2[ORG_A], kid="a-enc-inconnue"))
    _rejected(start(app, client, op="7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"), "DECRYPT_FAILED")


def test_contexte_faux_refuse(app, client):
    # Mêmes octets, même empreinte, mais la preuve désigne une autre publication : l'AAD ne correspond plus.
    sealed, envs = seal(OTHER_PUB)
    offer(app, sealed=sealed, envelope=envs[ORG_A], pub=PUB)
    body = _rejected(start(app, client), "DECRYPT_FAILED")
    assert "login-portal" not in json.dumps(body)


def test_format_invalide_refuse(app, client):
    blob = b"NOPE" + bytes(64)
    sealed, envs = seal()
    offer(app, sealed=sealed, envelope=envs[ORG_A], digest=packets.fingerprint(blob))
    app.state.producer.blob = blob
    _rejected(start(app, client), "FORMAT_INVALID")


def test_enveloppe_illisible(app, client):
    sealed, _ = seal()
    offer(app, sealed=sealed, envelope="pas un objet")
    _rejected(start(app, client), "DECRYPT_FAILED")


# ------------------------------------------------------------------ CA4 : erreurs du producteur et du registre
@pytest.mark.parametrize("status,code", [(403, "ACCESS_DENIED"), (410, "PACKAGE_UNAVAILABLE"),
                                         (401, "ORG_NOT_ACTIVE")])
def test_refus_du_producteur(app, client, status, code):
    offer(app)
    app.state.producer.status = status
    _rejected(start(app, client), code)


def test_producteur_injoignable_puis_reprise(app, client):
    offer(app)
    app.state.producer.down = True
    r = start(app, client)
    assert r.status_code == 503 and r.json()["code"] == "PRODUCER_UNAVAILABLE"
    app.state.producer.down = False
    retry = start(app, client)
    assert retry.status_code == 202 and retry.json()["state"] == "verified"


def test_producteur_erreur_interne_reportee(app, client):
    offer(app)
    app.state.producer.status = 500
    assert start(app, client).json()["code"] == "PRODUCER_UNAVAILABLE"


def test_version_retiree(app, client):
    offer(app, status="withdrawn")
    _rejected(start(app, client), "PACKAGE_UNAVAILABLE")
    assert app.state.producer.requests == []


def test_non_destinataire_ou_inconnue(app, client):
    offer(app, recipients=(ORG_C,))
    assert start(app, client).status_code == 404
    assert start(app, client, op="8f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b", pub=OTHER_PUB).status_code == 404
    assert app.state.producer.requests == []


def test_registre_ou_annuaire_indisponible(app, client):
    offer(app)
    app.state.chain.down = True
    assert start(app, client).json()["code"] == "CHAIN_UNREACHABLE"
    app.state.chain.down = False
    app.state.directory.down = True
    assert start(app, client).status_code == 503
    app.state.directory.down = False
    assert start(app, client).json()["state"] == "verified"


def test_copie_locale_alteree_bloque_la_previsualisation(app, client, tmp_path):
    offer(app)
    task = start(app, client).json()
    stored = tmp_path / "data" / "receptions" / task["import_id"] / "packet.cti1"
    data = bytearray(stored.read_bytes())
    data[-1] ^= 0xFF
    stored.write_bytes(bytes(data))
    r = read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}/preview")
    assert r.status_code == 409 and "login-portal" not in r.text


# ------------------------------------------------------------------ rôles et validation
def test_lecteur_ne_lance_pas_mais_consulte(app, client):
    offer(app)
    assert start(app, client, role="reader").status_code == 403
    task = start(app, client, role="org_admin").json()
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}").status_code == 200


@pytest.mark.parametrize("body", [{"publication_id": "x", "version": 1}, {"publication_id": PUB, "version": 0},
                                  {"publication_id": PUB, "version": True}, {"publication_id": PUB, "version": 1, "x": 1},
                                  {"publication_id": PUB, "version": 1, "auto_import": "oui"}])
def test_requete_invalide(app, client, body):
    r = client.post(main.RECEPTIONS_PATH, json=body,
                    headers={**app.state.gateway.headers("contributor", "sharing"), "Idempotency-Key": OP})
    assert r.status_code == 422


def test_cle_d_idempotence_obligatoire_et_reference_inconnue(app, client):
    r = client.post(main.RECEPTIONS_PATH, json={"publication_id": PUB, "version": 1},
                    headers=app.state.gateway.headers("contributor", "sharing"))
    assert r.status_code == 422
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{OP}").status_code == 404
    assert read(app, client, f"{main.RECEPTIONS_PATH}/pas-un-uuid/preview").status_code == 404


def test_import_automatique_sans_cti_s_arrete_a_verified(app, client):
    offer(app)
    assert start(app, client, auto_import=True).json()["state"] == "verified"


# ------------------------------------------------------------------ US-035 : organisation suspendue
def test_reception_refusee_apres_suspension(app, client, monkeypatch):
    offer(app)
    monkeypatch.setattr(app.state.chain, "status", lambda org_id: "suspended")
    response = start(app, client)
    assert response.status_code == 403 and response.json()["code"] == "ORG_NOT_ACTIVE"
    assert app.state.producer.requests == []


def test_reception_anterieure_reste_lisible_apres_suspension(app, client, monkeypatch):
    offer(app)
    task = start(app, client).json()
    monkeypatch.setattr(app.state.chain, "status", lambda org_id: "suspended")
    replay = start(app, client)
    assert replay.status_code == 202 and replay.json() == task
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}/preview").status_code == 200
