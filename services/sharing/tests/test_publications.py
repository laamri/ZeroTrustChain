"""Tests US-026 : publication d'un brouillon jusqu'à la confirmation de sa preuve.

Le registre est simulé (FakeLedger) ; le chiffrement, les enveloppes et le stockage sont les vrais
modules (US-022/023/024). Aucun fichier du dépôt n'est lu hors du dossier du service (image CI).
"""
from __future__ import annotations

import copy
import json
import uuid

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ztc_auth import CallerTokenIssuer
from ztc_auth.testing import FakeGateway

from app import envelopes, main, packets, schemas
from app.directory import DirectoryUnavailable, RecipientRejected, VerifiedKey, fingerprint
from app.publications import HttpLedger, LedgerRejected, LedgerUnavailable, UnconfiguredLedger
from app.storage import StorageError
from tests.test_drafts import ATTRS, EVENT, FILTERED, ORG_A, ORG_B, ROOT, FakeCti, FakeChain

ORG_E = "0x" + "e" * 64
KEYS = {org: rsa.generate_private_key(public_exponent=65537, key_size=3072) for org in (ORG_A, ORG_B, ORG_E)}
TX = "0x" + "ab" * 32


def verified(org_id: str, private=None) -> VerifiedKey:
    public = (private or KEYS[org_id]).public_key()
    return VerifiedKey(org_id, "Org " + org_id[2], f"{org_id[2]}-enc-2026", fingerprint(public), public)


class Directory:
    def __init__(self):
        self.keys = {org: verified(org) for org in KEYS}
        self.refused, self.down = {}, False

    def verify(self, org_id):
        if self.down:
            raise DirectoryUnavailable("annuaire des clés injoignable")
        if org_id in self.refused or org_id not in self.keys:
            raise RecipientRejected(self.refused.get(org_id, "aucune clé de chiffrement vérifiée"))
        return self.keys[org_id]


class FakeLedger:
    """Service blockchain simulé : `submit` reçoit la commande, `get` rend l'état scripté."""

    def __init__(self):
        self.submitted, self.reads = [], 0
        self.on_submit = lambda op, body: {"operation_id": op, "state": "submitted", "tx_hash": TX}
        self.on_get = lambda op: {"operation_id": op, "state": "confirmed", "tx_hash": TX, "block_number": 42,
                                  "confirmed_at": "2026-12-10T12:00:00Z"}

    def submit(self, operation_id, body):
        self.submitted.append((operation_id, body))
        return self.on_submit(operation_id, body)

    def get(self, operation_id):
        self.reads += 1
        return self.on_get(operation_id)


@pytest.fixture
def gateway(tmp_path):
    return FakeGateway(tmp_path / "gw", "org-a", ORG_A)


@pytest.fixture
def app(monkeypatch, tmp_path, gateway):
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    ledger = FakeLedger()
    application = main.create_app(cti=FakeCti(), directory=Directory(), ledger=ledger, chain=FakeChain())
    publisher = application.state.publisher
    publisher.background, publisher.sleep, publisher.poll_timeout = False, lambda _s: None, 0.0
    application.state.ledger_fake = ledger
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def headers(gateway, role="contributor", **extra):
    out = gateway.headers(role, "sharing", user_id=str(uuid.uuid4()))
    out.update(extra)
    return out


def new_draft(client, gateway, recipients=(ORG_B,)) -> dict:
    response = client.post(main.DRAFTS_PATH, headers=headers(gateway, **{"Idempotency-Key": str(uuid.uuid4())}),
                           json={"source_event_uuid": EVENT, "selected_attribute_uuids": ATTRS,
                                 "recipients": list(recipients)})
    assert response.status_code == 201, response.text
    return response.json()


def publish(client, gateway, draft_id, *, key=None, role="contributor"):
    return client.post(f"{main.DRAFTS_PATH}/{draft_id}/publish",
                       headers=headers(gateway, role, **{"Idempotency-Key": key or str(uuid.uuid4())}))


def read(client, gateway, draft_id):
    return client.get(f"{main.DRAFTS_PATH}/{draft_id}", headers=headers(gateway, "reader"))


# ------------------------------------------------------------------ succès
def test_publication_a_pour_b_aboutit_a_un_paquet_une_preuve_et_disponible(app, client, gateway):
    draft = new_draft(client, gateway)
    response = publish(client, gateway, draft["draft_id"])
    assert response.status_code == 202, response.text
    assert response.headers["idempotency-replayed"] == "false"
    assert response.headers["location"].endswith(draft["draft_id"])
    done = response.json()
    assert not schemas.errors("draft.schema.json", done)
    assert done["state"] == "available"
    assert done["tx"] == {"tx_hash": TX, "block_number": 42, "confirmed_at": "2026-12-10T12:00:00Z"}
    assert (done["publication_id"], done["version"]) == (draft["publication_id"], 1)

    # Transaction : la commande publish porte l'empreinte du paquet réellement stocké.
    (operation_id, body), = app.state.ledger_fake.submitted
    assert body == {"action": "publish", "publication_id": draft["publication_id"], "version": 1,
                    "previous_version": None, "ciphertext_hash": done["ciphertext_sha256"], "recipients": [ORG_B]}
    stored = app.state.packet_store.get(draft["publication_id"], 1)
    assert stored.state == "confirmed" and stored.sha256 == done["ciphertext_sha256"]
    assert packets.fingerprint(stored.blob) == done["ciphertext_sha256"]
    assert app.state.drafts.ledger_operation(draft["draft_id"]) == operation_id

    # B ouvre son enveloppe et retrouve exactement l'instantané figé du brouillon ; A aussi (producteur).
    context = packets.PacketContext(draft["publication_id"], 1, ORG_A)
    for org in (ORG_B, ORG_A):
        ring = envelopes.KeyRing(org, {verified(org).kid: KEYS[org]})
        key = ring.unwrap(envelopes.load_envelope(app.state.packet_store, draft["publication_id"], 1, org))
        clear = packets.open_packet(stored.blob, key, context, expected_sha256=done["ciphertext_sha256"])
        assert clear["content"]["Event"]["Attribute"] == FILTERED["Event"]["Attribute"]
    with pytest.raises(StorageError):  # aucune enveloppe pour une organisation non destinataire
        app.state.packet_store.get_envelope(draft["publication_id"], 1, ORG_E)

    # Le détail renvoie le même état, avec la corrélation vers la demande de publication.
    detail = read(client, gateway, draft["draft_id"])
    assert detail.json() == done and detail.headers["x-correlation-id"] == response.headers["x-correlation-id"]


def test_double_validation_renvoie_la_meme_publication(app, client, gateway):
    draft = new_draft(client, gateway)
    key = str(uuid.uuid4())
    first = publish(client, gateway, draft["draft_id"], key=key)
    same_key = publish(client, gateway, draft["draft_id"], key=key)
    other_key = publish(client, gateway, draft["draft_id"])
    assert first.status_code == same_key.status_code == other_key.status_code == 202
    assert same_key.headers["idempotency-replayed"] == other_key.headers["idempotency-replayed"] == "true"
    assert same_key.json() == other_key.json() == first.json()
    assert len(app.state.ledger_fake.submitted) == 1  # une seule transaction, pas de seconde V1
    assert app.state.packet_store.versions(draft["publication_id"]) == [1]


def test_cle_deja_utilisee_pour_un_autre_brouillon(client, gateway):
    key = str(uuid.uuid4())
    assert publish(client, gateway, new_draft(client, gateway)["draft_id"], key=key).status_code == 202
    response = publish(client, gateway, new_draft(client, gateway)["draft_id"], key=key)
    assert response.status_code == 409 and response.json()["code"] == "IDEMPOTENCY_CONFLICT"


def test_version_suivante_soumise_avec_la_version_precedente(app, client, gateway):
    v1 = new_draft(client, gateway)
    publish(client, gateway, v1["draft_id"])
    app.state.chain.confirm(app.state.drafts.get(v1["draft_id"]))
    response = client.post(main.DRAFTS_PATH, headers=headers(gateway, **{"Idempotency-Key": str(uuid.uuid4())}),
                           json={"source_event_uuid": EVENT, "selected_attribute_uuids": ATTRS[:1], "recipients": [ORG_B],
                                 "previous": {"publication_id": v1["publication_id"], "version": 1}, "confirm_recipients": True})
    v2 = response.json()
    assert publish(client, gateway, v2["draft_id"]).json()["state"] == "available"
    body = app.state.ledger_fake.submitted[-1][1]
    assert (body["publication_id"], body["version"], body["previous_version"]) == (v1["publication_id"], 2, 1)


def test_suivi_par_lecture_quand_la_confirmation_arrive_plus_tard(app, client, gateway):
    ledger = app.state.ledger_fake
    ledger.on_get = lambda op: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    draft = new_draft(client, gateway)
    pending = publish(client, gateway, draft["draft_id"]).json()
    assert pending["state"] == "submitted" and pending["tx"] == {"tx_hash": TX}
    assert not schemas.errors("draft.schema.json", pending)
    # Avant confirmation, le paquet n'est pas marqué confirmé : il n'est servi à personne.
    assert app.state.packet_store.get(draft["publication_id"], 1).state == "stored"
    ledger.on_get = FakeLedger().on_get
    assert read(client, gateway, draft["draft_id"]).json()["state"] == "available"


def test_envoi_en_attente_sans_hash_reste_prepare(app, client, gateway):
    app.state.ledger_fake.on_submit = lambda op, body: {"operation_id": op, "state": "pending"}
    app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "pending"}
    draft = new_draft(client, gateway)
    document = publish(client, gateway, draft["draft_id"]).json()
    assert document["state"] == "prepared" and "tx" not in document
    assert not schemas.errors("draft.schema.json", document)


# ------------------------------------------------------------------ échecs : jamais de succès affiché
def failed(document: dict, code: str, at_state: str) -> None:
    assert document["state"] == "failed", document
    assert document["failure"]["code"] == code and document["failure"]["at_state"] == at_state
    assert not schemas.errors("draft.schema.json", document)
    text = json.dumps(document["failure"])
    for attribute in FILTERED["Event"]["Attribute"]:  # raison assainie : aucun IOC
        assert attribute["value"] not in text


def test_cle_du_producteur_non_publiee(app, client, gateway):
    draft = new_draft(client, gateway)
    app.state.directory.refused[ORG_A] = "aucune clé de chiffrement vérifiée"
    document = publish(client, gateway, draft["draft_id"]).json()
    failed(document, "VALIDATION_FAILED", "draft")
    assert "votre organisation" in document["failure"]["message"]
    assert app.state.ledger_fake.submitted == [] and app.state.packet_store.versions(draft["publication_id"]) == []


def test_cle_du_destinataire_changee_depuis_le_brouillon(app, client, gateway):
    draft = new_draft(client, gateway)
    app.state.directory.keys[ORG_B] = verified(ORG_B, rsa.generate_private_key(public_exponent=65537, key_size=3072))
    failed(publish(client, gateway, draft["draft_id"]).json(), "CONFLICT", "draft")
    assert app.state.ledger_fake.submitted == []


def test_annuaire_injoignable(app, client, gateway):
    draft = new_draft(client, gateway)
    app.state.directory.down = True
    document = publish(client, gateway, draft["draft_id"]).json()
    failed(document, "CHAIN_UNREACHABLE", "draft")
    assert document["failure"]["retryable"] is True


def test_echec_de_chiffrement(app, client, gateway, monkeypatch):
    draft = new_draft(client, gateway)

    def refuse(*_a, **_k):
        raise packets.PacketError("PAYLOAD_TOO_LARGE", "paquet supérieur à 10 Mio")

    monkeypatch.setattr(packets, "prepare", refuse)
    failed(publish(client, gateway, draft["draft_id"]).json(), "PAYLOAD_TOO_LARGE", "draft")
    assert app.state.ledger_fake.submitted == []


def test_echec_de_stockage(app, client, gateway, monkeypatch):
    draft = new_draft(client, gateway)

    def refuse(*_a, **_k):
        raise StorageError("INTERNAL", "espace disque insuffisant : paquet non stocké")

    monkeypatch.setattr(app.state.packet_store, "put", refuse)
    failed(publish(client, gateway, draft["draft_id"]).json(), "INTERNAL", "draft")
    assert app.state.ledger_fake.submitted == []


def test_transaction_refusee_avant_envoi_supprime_le_paquet(app, client, gateway):
    def refuse(op, body):
        raise LedgerRejected("ROLE_FORBIDDEN")

    app.state.ledger_fake.on_submit = refuse
    draft = new_draft(client, gateway)
    failed(publish(client, gateway, draft["draft_id"]).json(), "ROLE_FORBIDDEN", "prepared")
    assert app.state.packet_store.versions(draft["publication_id"]) == []


def test_revert_ne_produit_aucun_succes(app, client, gateway):
    app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "reverted", "tx_hash": TX,
                                                "block_number": 43, "revert_reason": "version déjà publiée"}
    draft = new_draft(client, gateway)
    document = publish(client, gateway, draft["draft_id"]).json()
    failed(document, "TX_FAILED", "submitted")
    assert "version déjà publiée" in document["failure"]["message"]
    assert app.state.packet_store.versions(draft["publication_id"]) == []
    assert read(client, gateway, draft["draft_id"]).json()["state"] == "failed"  # aucune relance à la lecture


def test_envoi_incertain_reste_soumis(app, client, gateway):
    app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "failed", "tx_hash": TX,
                                                "revert_reason": "envoi refusé ou incertain"}
    draft = new_draft(client, gateway)
    assert publish(client, gateway, draft["draft_id"]).json()["state"] == "submitted"
    assert app.state.packet_store.versions(draft["publication_id"]) == [1]


def test_service_blockchain_injoignable_conserve_le_paquet(app, client, gateway):
    def down(*_a):
        raise LedgerUnavailable("service blockchain injoignable")

    app.state.ledger_fake.on_submit, app.state.ledger_fake.on_get = down, down
    draft = new_draft(client, gateway)
    document = publish(client, gateway, draft["draft_id"]).json()
    failed(document, "CHAIN_UNREACHABLE", "prepared")
    assert "inconnue" in document["failure"]["message"]
    assert app.state.packet_store.versions(draft["publication_id"]) == [1]  # issue inconnue : rien n'est effacé


def test_service_blockchain_jamais_atteint(app, client, gateway):
    def down(*_a):
        raise LedgerUnavailable("service blockchain injoignable")

    app.state.ledger_fake.on_submit, app.state.ledger_fake.on_get = down, lambda op: None
    draft = new_draft(client, gateway)
    failed(publish(client, gateway, draft["draft_id"]).json(), "CHAIN_UNREACHABLE", "prepared")
    assert app.state.packet_store.versions(draft["publication_id"]) == []


def test_preuve_confirmee_mais_paquet_absent(app, client, gateway, monkeypatch):
    draft = new_draft(client, gateway)

    def missing(*_a):
        raise StorageError("NOT_FOUND", "version absente")

    monkeypatch.setattr(app.state.packet_store, "confirm", missing)
    document = publish(client, gateway, draft["draft_id"]).json()
    assert document["state"] == "unavailable" and not schemas.errors("draft.schema.json", document)
    assert document["tx"]["block_number"] == 42


def test_registre_non_configure(monkeypatch, tmp_path, gateway):
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    application = main.create_app(cti=FakeCti(), directory=Directory(), ledger=UnconfiguredLedger())
    application.state.publisher.background = False
    client = TestClient(application, raise_server_exceptions=False)
    draft = new_draft(client, gateway)
    failed(publish(client, gateway, draft["draft_id"]).json(), "CHAIN_UNREACHABLE", "prepared")


# ------------------------------------------------------------------ accès et requête
def test_lecteur_ne_peut_pas_publier(client, gateway):
    draft = new_draft(client, gateway)
    response = publish(client, gateway, draft["draft_id"], role="reader")
    assert response.status_code == 403


@pytest.mark.parametrize("key", [None, "pas-une-cle", str(uuid.uuid1())])
def test_cle_d_idempotence_obligatoire(client, gateway, key):
    draft = new_draft(client, gateway)
    extra = {} if key is None else {"Idempotency-Key": key}
    response = client.post(f"{main.DRAFTS_PATH}/{draft['draft_id']}/publish", headers=headers(gateway, **extra))
    assert response.status_code == 422 and response.json()["code"] == "VALIDATION_FAILED"


def test_brouillon_inconnu(client, gateway):
    assert publish(client, gateway, str(uuid.uuid4())).status_code == 404
    assert publish(client, gateway, "pas-un-uuid").status_code == 404


# ------------------------------------------------------------------ client du service blockchain
def ledger_client(handler):
    issuer = CallerTokenIssuer(ed25519.Ed25519PrivateKey.generate(), org_slug="org-a", caller="sharing")
    return HttpLedger("http://blockchain-org-a:8003", issuer, transport=httpx.MockTransport(handler))


def test_client_blockchain_jeton_appelant_et_reponses():
    seen = []

    def handler(request):
        seen.append(request)
        if request.method == "POST":
            return httpx.Response(202, json={"operation_id": request.headers["idempotency-key"], "state": "pending"})
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    client = ledger_client(handler)
    op = str(uuid.uuid4())
    assert client.submit(op, {"action": "publish"}) == {"operation_id": op, "state": "pending"}
    assert client.get(op) is None
    post = seen[0]
    assert post.url.path == "/internal/chain/transactions" and post.headers["idempotency-key"] == op
    import jwt
    claims = jwt.decode(post.headers["authorization"].split()[1], options={"verify_signature": False})
    assert claims["aud"] == "ztc:blockchain" and claims["role"] == "service:sharing"


@pytest.mark.parametrize("response, error", [
    (httpx.Response(403, json={"code": "ROLE_FORBIDDEN"}), LedgerRejected),
    (httpx.Response(422, text="pas du json"), LedgerRejected),
    (httpx.Response(503, json={"code": "CHAIN_UNREACHABLE"}), LedgerUnavailable),
    (httpx.Response(429, json={"code": "RATE_LIMITED"}), LedgerUnavailable),
    (httpx.Response(202, json={"state": "inconnu"}), LedgerUnavailable),
    (httpx.Response(202, text="<html>"), LedgerUnavailable),
])
def test_client_blockchain_erreurs(response, error):
    client = ledger_client(lambda request: copy.copy(response))
    with pytest.raises(error):
        client.submit(str(uuid.uuid4()), {"action": "publish"})


def test_client_blockchain_injoignable():
    def handler(request):
        raise httpx.ConnectError("refusé", request=request)

    with pytest.raises(LedgerUnavailable):
        ledger_client(handler).get(str(uuid.uuid4()))


# ------------------------------------------------------------------ US-035 : organisation suspendue
class _Status:
    def __init__(self, value):
        self.value = value

    def status(self, org_id):
        assert org_id == ORG_A
        return self.value


def test_publication_refusee_apres_suspension_avec_session_anterieure(app, client, gateway):
    draft = new_draft(client, gateway)  # session et brouillon obtenus avant la suspension
    app.state.chain = _Status("suspended")
    response = publish(client, gateway, draft["draft_id"])
    assert response.status_code == 403 and response.json()["code"] == "ORG_NOT_ACTIVE"
    assert app.state.ledger_fake.submitted == []
    assert read(client, gateway, draft["draft_id"]).json()["state"] == "draft"
    app.state.chain = _Status("active")
    assert publish(client, gateway, draft["draft_id"]).json()["state"] == "available"


def test_publication_anterieure_reste_lisible_apres_suspension(app, client, gateway):
    draft = new_draft(client, gateway)
    key = str(uuid.uuid4())
    assert publish(client, gateway, draft["draft_id"], key=key).json()["state"] == "available"
    app.state.chain = _Status("suspended")
    replay = publish(client, gateway, draft["draft_id"], key=key)
    assert replay.status_code == 202 and replay.json()["state"] == "available"  # preuve conservée, rien d'effacé
    assert len(app.state.ledger_fake.submitted) == 1
