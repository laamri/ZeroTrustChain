"""Tests US-029 : servir uniquement le paquet d'une publication autorisée (API d'échange producteur).

Requêtes réellement signées (Ed25519, ztc_auth.exchange) ; registre et annuaire simulés ; paquet,
enveloppes et stockage réels (US-022/023/024). Aucun fichier du dépôt n'est lu hors du service.
"""
from __future__ import annotations

import base64
import logging
from datetime import datetime, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth import CallerTokenIssuer, ProblemError
from ztc_auth.exchange import sign_headers
from ztc_auth.testing import FakeGateway

from app import envelopes, exchange, main, packets
from app.directory import DirectoryUnavailable, RecipientRejected, VerifiedKey, fingerprint
from tests.test_drafts import FILTERED, ORG_A, ORG_B, ROOT

ORG_C = "0x" + "c" * 64
PUB = "0x" + "12" * 32
TX = "0x" + "ab" * 32
CHAIN_ID = 20261
RSA = {org: rsa.generate_private_key(public_exponent=65537, key_size=3072) for org in (ORG_A, ORG_B)}
SIGNING = {org: ed25519.Ed25519PrivateKey.generate() for org in (ORG_B, ORG_C)}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def verified(org):
    public = RSA[org].public_key()
    return VerifiedKey(org, "Org", f"{org[2]}-enc-2026", fingerprint(public), public)


class Directory:
    """Entrées d'annuaire : clés de signature des requêtes d'échange de B et C."""

    def __init__(self):
        self.down, self.calls = False, 0
        self.entries = {org: {"org_id": org, "status": "active", "request_signing_keys": [{
            "kid": f"{org[2]}-sig-2026", "alg": "Ed25519", "not_before": "2026-01-01T00:00:00Z",
            "public_key": b64u(key.public_key().public_bytes_raw())}]} for org, key in SIGNING.items()}

    def entry(self, org_id):
        self.calls += 1
        if self.down:
            raise DirectoryUnavailable("annuaire injoignable")
        if org_id not in self.entries:
            raise RecipientRejected("absente")
        return self.entries[org_id]

    def verify(self, org_id):
        return verified(org_id)


class Chain:
    def __init__(self):
        self.statuses = {ORG_B: "active", ORG_C: "active"}
        self.proofs, self.down = {}, False

    def status(self, org_id):
        if self.down:
            raise ProblemError("CHAIN_UNREACHABLE")
        if org_id not in self.statuses:
            raise ProblemError("NOT_FOUND")
        return self.statuses[org_id]

    def proof(self, publication_id, version):
        if self.down:
            raise ProblemError("CHAIN_UNREACHABLE")
        if (publication_id, version) not in self.proofs:
            raise ProblemError("NOT_FOUND")
        return self.proofs[(publication_id, version)]


@pytest.fixture
def app(monkeypatch, tmp_path):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("CHAIN_ID", str(CHAIN_ID))
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    application = main.create_app(directory=Directory(), chain=Chain())
    application.state.gateway = gateway
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def publish(app, version=1, recipients=(ORG_B,), status="active", confirm=True) -> str:
    """Paquet réel de A pour `recipients`, stocké (et confirmé), avec sa preuve dans le registre simulé."""
    context = packets.PacketContext(PUB, version, ORG_A)
    sealed = packets.prepare({"schema": "cti-share/plaintext/v1", "publication_id": PUB, "version": version,
                              "producer_org_id": ORG_A, "content": FILTERED}, context)
    wrapped = envelopes.wrap_for_draft(sealed.key, context, draft_recipients=list(recipients),
                                       recipient_keys={r: verified(r) for r in recipients}, producer_key=verified(ORG_A))
    envelopes.store_sealed(app.state.packet_store, sealed, wrapped)
    if confirm:
        app.state.packet_store.confirm(PUB, version)
    app.state.chain.proofs[(PUB, version)] = {
        "publication_id": PUB, "version": version, "previous_version": None if version == 1 else version - 1,
        "author_org_id": ORG_A, "author_account": "0x" + "1" * 40, "ciphertext_hash": sealed.ciphertext_sha256,
        "recipients": list(recipients), "status": status, "tx": {"tx_hash": TX, "block_number": 9,
                                                                 "confirmed_at": "2026-12-10T12:00:00Z"},
        "recorded_at": "2026-12-10T12:00:00Z"}
    return sealed.ciphertext_sha256


def path(kind="package", pub=PUB, version=1):
    return f"/exchange/v1/publications/{pub}/versions/{version}/{kind}"


def signed(org, target, **overrides):
    params = {"chain_id": CHAIN_ID, "org_id": org, "kid": f"{org[2]}-sig-2026", "recipient_org_id": ORG_A,
              "method": "GET", "target": target}
    params.update(overrides)
    return sign_headers(SIGNING.get(org, ed25519.Ed25519PrivateKey.generate()), **params)


def get(client, org, target, **overrides):
    return client.get(target, headers=signed(org, target, **overrides))


# ------------------------------------------------------------------ CA1 : B autorisée
def test_b_recoit_le_paquet_exact_et_sa_seule_enveloppe(app, client):
    digest = publish(app, recipients=(ORG_B,))
    response = get(client, ORG_B, path())
    assert response.status_code == 200, response.text
    blob = response.content
    assert packets.fingerprint(blob) == digest == response.headers["digest-sha256"]
    assert response.headers["content-type"] == "application/octet-stream"
    assert (response.headers["cti-share-publication"], response.headers["cti-share-version"]) == (PUB, "1")
    assert response.headers["cti-share-proof-tx"] == TX and response.headers["cache-control"] == "no-store"

    envelope = get(client, ORG_B, path("key-envelope"))
    assert envelope.status_code == 200, envelope.text
    entry = envelope.json()
    assert set(entry) == {"org_id", "kid", "alg", "wrapped_key"} and entry["org_id"] == ORG_B
    assert entry["alg"] == "RSA-OAEP-256" and len(entry["wrapped_key"]) == 512
    # B déchiffre avec sa clé : le contenu est exactement celui publié par A.
    ring = envelopes.KeyRing(ORG_B, {entry["kid"]: RSA[ORG_B]})
    key = ring.unwrap(envelopes.Envelope.from_manifest_entry(entry, publication_id=PUB, version=1))
    clear = packets.open_packet(blob, key, packets.PacketContext(PUB, 1, ORG_A), expected_sha256=digest)
    assert clear["content"] == FILTERED


def test_paquet_transmis_en_flux_par_morceaux(app):
    blob = bytes(range(256)) * 600
    parts = list(exchange.chunks(blob))
    assert len(parts) == 3 and b"".join(parts) == blob


# ------------------------------------------------------------------ CA2 : C non autorisée
def test_c_non_destinataire_ne_recoit_rien(app, client, caplog):
    digest = publish(app, recipients=(ORG_B,))
    caplog.set_level(logging.INFO, logger="ztc.sharing.exchange")
    for kind in ("package", "key-envelope"):
        response = get(client, ORG_C, path(kind))
        assert response.status_code == 403, response.text
        body = response.json()
        assert body["code"] == "ACCESS_DENIED" and response.headers["content-type"].startswith("application/problem+json")
        text = response.text + "".join(response.headers.values())
        for secret in (digest, ORG_B, TX):  # ni empreinte, ni destinataires, ni transaction
            assert secret not in text
    # Journal : références et résultat, jamais de contenu.
    assert "resultat=ACCESS_DENIED" in caplog.text and "login-portal" not in caplog.text


def test_publication_inconnue_ou_d_une_autre_organisation(app, client):
    publish(app)
    assert get(client, ORG_B, path(version=2)).json()["code"] == "NOT_FOUND"
    app.state.chain.proofs[(PUB, 1)]["author_org_id"] = ORG_C
    assert get(client, ORG_B, path()).status_code == 404


# ------------------------------------------------------------------ CA3 : retrait, suspension, droits illisibles
def test_version_retiree_bloque_la_transmission(app, client):
    publish(app, status="withdrawn")
    for kind in ("package", "key-envelope"):
        response = get(client, ORG_B, path(kind))
        assert response.status_code == 410 and response.json()["code"] == "PACKAGE_UNAVAILABLE"


def test_destinataire_retire_depuis_la_publication(app, client):
    publish(app, recipients=(ORG_B,))
    app.state.chain.proofs[(PUB, 1)]["recipients"] = [ORG_C]  # destinataires courants relus à chaque requête
    assert get(client, ORG_B, path()).status_code == 403


def test_organisation_suspendue(app, client):
    publish(app)
    app.state.chain.statuses[ORG_B] = "suspended"
    response = get(client, ORG_B, path())
    assert response.status_code == 403 and response.json()["code"] == "ORG_NOT_ACTIVE"


def test_registre_illisible_bloque(app, client):
    publish(app)
    app.state.chain.down = True
    response = get(client, ORG_B, path())
    assert response.status_code == 503 and response.json()["code"] == "CHAIN_UNREACHABLE"


def test_preuve_illisible_apres_authentification(app, client, monkeypatch):
    publish(app)

    def broken(*_a):
        raise ProblemError("CHAIN_UNREACHABLE")

    monkeypatch.setattr(app.state.chain, "proof", broken)
    assert get(client, ORG_B, path()).json()["code"] == "CHAIN_UNREACHABLE"
    app.state.chain.proof = lambda *_a: {"publication_id": PUB, "version": 1, "recipients": "pas une liste"}
    assert get(client, ORG_B, path()).json()["code"] == "CHAIN_UNREACHABLE"


def test_annuaire_injoignable(app, client):
    publish(app)
    app.state.directory.down = True
    assert get(client, ORG_B, path()).json()["code"] == "CHAIN_UNREACHABLE"


# ------------------------------------------------------------------ CA4 : fichier manquant, URL directe
def test_fichier_manquant_signale_indisponible(app, client):
    publish(app)
    # Version confirmée : l'API de stockage interdit la suppression, on retire donc le fichier du disque.
    stored = app.state.packet_store._version_dir(PUB, 1) / "packet.cti1"
    stored.unlink()
    response = get(client, ORG_B, path())
    assert response.status_code == 410 and response.json()["code"] == "PACKAGE_UNAVAILABLE"


def test_paquet_non_confirme_ou_empreinte_differente(app, client):
    publish(app, confirm=False)
    assert get(client, ORG_B, path()).json()["code"] == "PACKAGE_UNAVAILABLE"
    app.state.packet_store.confirm(PUB, 1)
    app.state.chain.proofs[(PUB, 1)]["ciphertext_hash"] = "0x" + "f" * 64
    assert get(client, ORG_B, path()).json()["code"] == "PACKAGE_UNAVAILABLE"


@pytest.mark.parametrize("url", [
    f"/data/packets/{PUB}/1/packet.cti1", f"/packets/{PUB}/1", f"/exchange/v1/packets/{PUB}/1",
    f"/exchange/v1/publications/{PUB}/versions/1/package/../key-envelope", "/exchange/v1/publications/x/versions/1/package",
])
def test_url_directe_sans_controle(app, client, url):
    publish(app)
    unsigned = client.get(url)
    assert unsigned.status_code in (401, 404)
    assert get(client, ORG_B, url).status_code in (401, 404)


def test_requete_non_signee_ou_rejouee(app, client):
    publish(app)
    assert client.get(path()).status_code == 401  # aucune en-tête CTI-Share
    headers = signed(ORG_B, path())
    assert client.get(path(), headers=headers).status_code == 200
    replay = client.get(path(), headers=headers)
    assert replay.status_code == 401 and replay.json()["code"] == "REPLAY_DETECTED"
    other_target = client.get(path("key-envelope"), headers=signed(ORG_B, path()))
    assert other_target.status_code == 401 and other_target.json()["code"] == "SIGNATURE_INVALID"


def test_jeton_utilisateur_ne_donne_pas_acces(app, client):
    publish(app)
    headers = app.state.gateway.headers("org_admin", "sharing")
    assert client.get(path(), headers=headers).status_code == 401


def test_cle_de_signature_inconnue_ou_revoquee(app, client):
    publish(app)
    assert get(client, ORG_B, path(), kid="b-sig-autre").json()["code"] == "SIGNATURE_INVALID"
    app.state.directory.entries[ORG_B]["request_signing_keys"][0]["revoked_at"] = "2026-06-01T00:00:00Z"
    fresh = main.create_app(directory=app.state.directory, chain=app.state.chain)  # cache neuf
    response = TestClient(fresh, raise_server_exceptions=False).get(path(), headers=signed(ORG_B, path()))
    assert response.json()["code"] == "SIGNATURE_INVALID"


def test_routes_utilisateur_toujours_protegees(app, client):
    assert client.get(main.DRAFTS_PATH + "/3f2b8c1e-5d4a-4b6c-9e8f-7a6b5c4d3e2f").status_code == 401


# ------------------------------------------------------------------ adaptateurs
def test_cle_de_signature_mise_en_cache(app):
    directory = app.state.directory
    keys = exchange.DirectorySigningKeys(directory)
    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    assert keys.key(ORG_B, "b-sig-2026", now) is not None
    assert keys.key(ORG_B, "b-sig-2026", now) is not None and directory.calls == 1
    assert keys.key(ORG_B, "b-sig-2026", datetime(2025, 12, 1, tzinfo=timezone.utc)) is None  # pas encore en vigueur
    assert keys.key("0x" + "9" * 64, "x-sig-2026", now) is None


def reader(handler):
    issuer = CallerTokenIssuer(ed25519.Ed25519PrivateKey.generate(), org_slug="org-a", caller="sharing")
    return exchange.ChainReader("http://blockchain-org-a:8003", issuer, transport=httpx.MockTransport(handler))


def test_lecteur_du_registre():
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path.startswith("/api/v1/chain/organizations/"):
            return httpx.Response(200, json={"org_id": ORG_B, "status": "active", "account": "0x" + "1" * 40})
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    chain = reader(handler)
    assert chain.status(ORG_B) == "active"
    with pytest.raises(ProblemError) as missing:
        chain.proof(PUB, 1)
    assert missing.value.code == "NOT_FOUND"
    import jwt
    claims = jwt.decode(seen[0].headers["authorization"].split()[1], options={"verify_signature": False})
    assert claims["aud"] == "ztc:blockchain" and claims["role"] == "service:sharing"


@pytest.mark.parametrize("response", [httpx.Response(503), httpx.Response(403, json={"code": "ROLE_FORBIDDEN"}),
                                      httpx.Response(200, text="<html>")])
def test_lecteur_du_registre_refuse_par_defaut(response):
    with pytest.raises(ProblemError) as exc:
        reader(lambda request: response).proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


# ------------------------------------------------------------------ US-035 : requête antérieure à la suspension
def test_requete_signee_avant_la_suspension_refusee_apres(app, client):
    publish(app)
    target = path()
    headers = signed(ORG_B, target)  # préparée pendant que B est active
    app.state.chain.statuses[ORG_B] = "suspended"  # suspension confirmée entre-temps : statut relu, pas de cache
    refused = client.get(target, headers=headers)
    assert refused.status_code == 403 and refused.json()["code"] == "ORG_NOT_ACTIVE"
    assert get(client, ORG_B, path("key-envelope")).status_code == 403
