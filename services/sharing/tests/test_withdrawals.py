"""Tests US-039 : retrait d'une publication par son producteur, trace conservée.

Registre et service blockchain simulés ; l'API d'échange (US-029) est la vraie : elle refuse la récupération
d'une version retirée.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from ztc_auth import ProblemError

from app import main
from app.publications import LedgerRejected, LedgerUnavailable
from tests.test_exchange import CHAIN_ID, ORG_B, PUB, TX, Chain, Directory, get as exchange_get, publish
from tests.test_drafts import ORG_A, ROOT

WITHDRAW = f"/api/v1/sharing/publications/{PUB}/versions/1/withdraw"
STATUS = f"/api/v1/sharing/publications/{PUB}/withdrawal"
REASON = {"reason": "Indicateurs obsolètes après analyse"}


class Ledger:
    """Service blockchain simulé : `submit` reçoit la commande, `get` rend l'état scripté."""

    def __init__(self):
        self.submitted, self.state, self.known = [], "submitted", True
        self.submit_error = None

    def submit(self, operation_id, body):
        if self.submit_error:
            raise self.submit_error
        self.submitted.append((operation_id, body))
        return {"operation_id": operation_id, "state": "submitted", "tx_hash": TX}

    def get(self, operation_id):
        if not self.known:
            return None
        task = {"operation_id": operation_id, "state": self.state, "tx_hash": TX}
        if self.state == "confirmed":
            task.update(block_number=77, confirmed_at="2026-12-11T12:00:00Z")
        return task


@pytest.fixture
def app(monkeypatch, tmp_path):
    from ztc_auth.testing import FakeGateway
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("CHAIN_ID", str(CHAIN_ID))
    monkeypatch.setenv("PUBLICATION_RECOVERY_INTERVAL", "0")
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    application = main.create_app(directory=Directory(), chain=Chain(), ledger=Ledger())
    application.state.gateway = gateway
    application.state.chain.statuses[ORG_A] = "active"
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def auth(app, role="contributor", org=ORG_A):
    return app.state.gateway.headers(role, "sharing", org_id=org)


def withdraw(app, client, body=REASON, key=None, role="contributor", org=ORG_A, path=WITHDRAW):
    headers = {**auth(app, role, org), "Idempotency-Key": key or str(uuid.uuid4())}
    return client.post(path, json=body, headers=headers)


def confirm_on_chain(app):
    """Effet du reçu confirmé dans le registre simulé : la version passe au statut withdrawn."""
    app.state.chain.proofs[(PUB, 1)]["status"] = "withdrawn"


def test_retrait_confirme_puis_recuperation_refusee(app, client):
    publish(app)
    assert exchange_get(client, ORG_B, f"/exchange/v1/publications/{PUB}/versions/1/package").status_code == 200
    response = withdraw(app, client)
    assert response.status_code == 202
    task = response.json()
    assert task["state"] == "submitted" and task["tx"]["tx_hash"] == TX and task["reason"] == REASON["reason"]
    ledger = app.state.publisher.ledger
    assert ledger.submitted[0][1] == {"action": "withdraw", "publication_id": PUB, "version": 1}

    ledger.state = "confirmed"
    confirm_on_chain(app)
    status = client.get(STATUS, headers=auth(app, "reader")).json()
    assert status["state"] == "confirmed" and status["tx"]["block_number"] == 77
    refused = exchange_get(client, ORG_B, f"/exchange/v1/publications/{PUB}/versions/1/package")
    assert refused.status_code == 410 and refused.json()["code"] == "PACKAGE_UNAVAILABLE"


def test_meme_cle_meme_tache_autre_corps_refuse(app, client):
    publish(app)
    key = str(uuid.uuid4())
    first = withdraw(app, client, key=key)
    again = withdraw(app, client, key=key)
    assert again.status_code == 202 and again.headers["Idempotency-Replayed"] == "true"
    assert again.json()["operation_id"] == first.json()["operation_id"]
    assert len(app.state.publisher.ledger.submitted) == 1
    other = withdraw(app, client, body={"reason": "Autre motif"}, key=key)
    assert other.status_code == 409 and other.json()["code"] == "IDEMPOTENCY_CONFLICT"
    second = withdraw(app, client)
    assert second.status_code == 409 and second.json()["code"] == "CONFLICT"  # un retrait actif par publication


def test_publication_d_une_autre_organisation_non_retiree(app, client):
    publish(app)
    app.state.chain.proofs[(PUB, 1)]["author_org_id"] = ORG_B
    response = withdraw(app, client)
    assert response.status_code == 403 and response.json()["code"] == "ACCESS_DENIED"
    assert app.state.publisher.ledger.submitted == []


def test_appel_non_autorise_rejete(app, client):
    publish(app)
    assert withdraw(app, client, role="reader").status_code == 403  # rôle sans withdrawPublication
    assert withdraw(app, client, org=ORG_B).status_code == 403  # jeton d'une autre organisation
    assert client.post(WITHDRAW, json=REASON, headers={"Idempotency-Key": str(uuid.uuid4())}).status_code == 401
    assert app.state.publisher.ledger.submitted == []


def test_retrait_en_attente_ou_reverte_jamais_presente_comme_confirme(app, client):
    publish(app)
    withdraw(app, client)
    ledger = app.state.publisher.ledger
    ledger.state = "pending"
    assert client.get(STATUS, headers=auth(app)).json()["state"] == "submitted"
    ledger.state = "reverted"
    reverted = client.get(STATUS, headers=auth(app)).json()
    assert reverted["state"] == "reverted" and "non retirée" in reverted["failure"]
    assert app.state.chain.proofs[(PUB, 1)]["status"] == "active"
    retry = withdraw(app, client)  # après un revert, une nouvelle demande est possible
    assert retry.status_code == 202 and retry.json()["operation_id"] != reverted["operation_id"]


def test_issue_inconnue_reste_en_attente_puis_renvoi_idempotent(app, client):
    publish(app)
    ledger = app.state.publisher.ledger
    ledger.submit_error = LedgerUnavailable("injoignable")
    task = withdraw(app, client).json()
    assert task["state"] == "pending" and "tx" not in task
    ledger.submit_error, ledger.known = None, False
    status = client.get(STATUS, headers=auth(app)).json()
    assert status["state"] == "submitted" and ledger.submitted[0][0] == task["operation_id"]


def test_refus_du_service_blockchain_explique(app, client):
    publish(app)
    app.state.publisher.ledger.submit_error = LedgerRejected("CONFLICT")
    task = withdraw(app, client).json()
    assert task["state"] == "failed" and "dernière version" in task["failure"]


def test_deja_retiree_ou_inconnue(app, client):
    publish(app, status="withdrawn")
    assert withdraw(app, client).json()["code"] == "CONFLICT"
    unknown = withdraw(app, client, path=f"/api/v1/sharing/publications/0x{'99' * 32}/versions/1/withdraw")
    assert unknown.status_code == 404


def test_registre_injoignable_aucun_envoi(app, client):
    publish(app)
    app.state.chain.down = True
    assert withdraw(app, client).status_code == 503
    assert app.state.publisher.ledger.submitted == []


@pytest.mark.parametrize("body", [None, {}, {"reason": "x"}, {"reason": "a" * 281}, {"reason": 3},
                                  {"reason": "motif valide", "status": "withdrawn"}])
def test_motif_valide_obligatoire(app, client, body):
    publish(app)
    response = withdraw(app, client, body=body)
    assert response.status_code == 422 and response.json()["code"] == "VALIDATION_FAILED"


def test_motif_normalise_et_version_invalide(app, client):
    publish(app)
    task = withdraw(app, client, body={"reason": "  ligne 1\n\tligne 2  "}).json()
    assert task["reason"] == "ligne 1 ligne 2"
    bad = withdraw(app, client, path=f"/api/v1/sharing/publications/{PUB}/versions/0/withdraw")
    assert bad.status_code == 422


def test_trace_conservee_et_statut_sans_retrait(app, client):
    publish(app)
    assert client.get(STATUS, headers=auth(app)).status_code == 404
    withdraw(app, client)
    app.state.publisher.ledger.state = "confirmed"
    confirm_on_chain(app)
    client.get(STATUS, headers=auth(app))
    proof = app.state.chain.proof(PUB, 1)  # la preuve de publication reste lisible, statut withdrawn
    assert proof["ciphertext_hash"] and proof["status"] == "withdrawn"


def test_organisation_suspendue_ne_retire_pas(app, client):
    publish(app)
    app.state.chain.statuses[ORG_A] = "suspended"
    response = withdraw(app, client)
    assert response.status_code == 403 and response.json()["code"] == "ORG_NOT_ACTIVE"


def test_chain_problem_propage(app):
    class Down:
        def proof(self, *_):
            raise ProblemError("CHAIN_UNREACHABLE")
    app.state.withdrawer.chain = Down()
    with pytest.raises(ProblemError):
        app.state.withdrawer.request(PUB, 1, "motif", str(uuid.uuid4()), "alice")
