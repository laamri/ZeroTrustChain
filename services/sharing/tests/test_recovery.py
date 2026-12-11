"""Tests US-037 : reprise des publications interrompues sans duplication.

Frontières testées : stockage (DraftStore / PacketStore réels), soumission et confirmation (FakeLedger).
"""
from __future__ import annotations

import threading
import time
import uuid

import pytest

from app import main, schemas
from app.publications import LedgerRejected, Publisher, RecoveryWorker
from app.storage import StorageError
from tests.test_publications import (TX, app, client, gateway, headers, new_draft, publish, read)  # noqa: F401


class Crash(BaseException):
    """Arrêt brutal du processus (ni Exception, ni échec enregistré)."""


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def claim(app, draft_id):
    app.state.drafts.claim_publication(draft_id, str(uuid.uuid4()))


def retry(client, gateway, draft_id, role="contributor"):
    return client.post(f"{main.DRAFTS_PATH}/{draft_id}/retry", headers=headers(gateway, role))


def worker(app):
    return RecoveryWorker(app.state.publisher)


# ------------------------------------------------------------------ CA1 arrêt juste après soumission
def test_arret_apres_soumission_retrouve_la_confirmation_sans_seconde_publication(app, client, gateway):
    ledger = app.state.ledger_fake
    draft = new_draft(client, gateway)
    claim(app, draft["draft_id"])

    def crash(op, body):
        ledger.submitted.append((op, body))  # le service blockchain a reçu la commande...
        raise Crash()                        # ...puis le processus s'arrête avant la réponse

    ledger.on_submit = lambda op, body: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    original = ledger.submit
    ledger.submit = crash
    with pytest.raises(Crash):
        app.state.publisher.start(draft["draft_id"], background=False)
    assert app.state.drafts.get(draft["draft_id"])["state"] == "prepared"
    operation_id = app.state.drafts.ledger_operation(draft["draft_id"])
    assert operation_id is not None

    ledger.submit = original
    # Redémarrage : nouveau publisher (autre propriétaire), même base.
    restarted = Publisher(app.state.drafts, app.state.packet_store, app.state.publisher.directory, ledger,
                          org_id=app.state.publisher.org_id, sleep=lambda _s: None, poll_timeout=0.0)
    assert RecoveryWorker(restarted).tick() == [draft["draft_id"]]
    done = app.state.drafts.get(draft["draft_id"])
    assert done["state"] == "available" and not schemas.errors("draft.schema.json", done)
    assert done["tx"]["tx_hash"] == TX
    assert len(ledger.submitted) == 1 and ledger.submitted[0][0] == operation_id  # aucune seconde transaction
    assert app.state.packet_store.versions(draft["publication_id"]) == [1]


def test_reprise_d_une_tache_soumise_suit_la_meme_operation(app, client, gateway):
    ledger = app.state.ledger_fake
    ledger.on_get = lambda op: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    draft = new_draft(client, gateway)
    assert publish(client, gateway, draft["draft_id"]).json()["state"] == "submitted"
    ledger.on_get = lambda op: {"operation_id": op, "state": "confirmed", "tx_hash": TX, "block_number": 7,
                                "confirmed_at": "2026-12-10T12:00:00Z"}
    worker(app).tick()
    assert app.state.drafts.get(draft["draft_id"])["state"] == "available"
    assert len(ledger.submitted) == 1


# ------------------------------------------------------------------ CA2 transitoire borné / définitif explicite
def test_erreur_transitoire_reprise_de_facon_bornee(app, client, gateway):
    ledger, publisher = app.state.ledger_fake, app.state.publisher
    clock = Clock()
    publisher.wall, publisher.max_attempts, publisher.backoff_s = clock, 3, 10.0

    def down(op, body):
        raise LedgerRejected("CHAIN_UNREACHABLE")

    ledger.on_submit = down
    draft = new_draft(client, gateway)
    first = publish(client, gateway, draft["draft_id"]).json()
    assert first["state"] == "failed" and first["failure"]["retryable"] is True

    assert worker(app).tick() == []  # attente exponentielle : pas avant l'échéance
    for _ in range(10):
        clock.now += 10_000
        worker(app).tick()
    final = app.state.drafts.get(draft["draft_id"])
    assert final["state"] == "failed" and final["failure"]["retryable"] is False
    assert "Abandon après 3 reprises" in final["failure"]["message"]
    assert len(ledger.submitted) == 1 + 3  # envoi initial + 3 reprises, puis arrêt
    assert not schemas.errors("draft.schema.json", final)

    # Le service revient : la relance habilitée repart (compteur remis à zéro) et aboutit.
    ledger.on_submit = lambda op, body: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    response = retry(client, gateway, draft["draft_id"])
    assert response.status_code == 202, response.text
    assert response.json()["state"] == "available"


def test_reprise_transitoire_aboutit_des_que_le_service_revient(app, client, gateway):
    ledger, publisher = app.state.ledger_fake, app.state.publisher
    clock = Clock()
    publisher.wall = clock
    ledger.on_submit = lambda op, body: (_ for _ in ()).throw(LedgerRejected("CHAIN_UNREACHABLE"))
    draft = new_draft(client, gateway)
    publish(client, gateway, draft["draft_id"])
    ledger.on_submit = lambda op, body: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    clock.now += 3600
    worker(app).tick()
    done = app.state.drafts.get(draft["draft_id"])
    assert done["state"] == "available" and len(ledger.submitted) == 2


def test_erreur_definitive_reste_en_echec_explicite(app, client, gateway):
    ledger, publisher = app.state.ledger_fake, app.state.publisher
    clock = Clock()
    publisher.wall = clock
    ledger.on_submit = lambda op, body: (_ for _ in ()).throw(LedgerRejected("VALIDATION_FAILED"))
    draft = new_draft(client, gateway)
    failed = publish(client, gateway, draft["draft_id"]).json()
    assert failed["state"] == "failed" and failed["failure"]["retryable"] is False
    clock.now += 10 ** 7
    assert worker(app).tick() == []
    assert len(ledger.submitted) == 1
    assert app.state.drafts.get(draft["draft_id"])["failure"]["code"] == "VALIDATION_FAILED"


def test_transaction_rejetee_relancee_avec_une_nouvelle_operation(app, client, gateway):
    ledger = app.state.ledger_fake
    ledger.on_get = lambda op: {"operation_id": op, "state": "reverted", "tx_hash": TX, "block_number": 3,
                                "revert_reason": "PublisherNotActive"}
    draft = new_draft(client, gateway)
    assert publish(client, gateway, draft["draft_id"]).json()["failure"]["code"] == "TX_FAILED"
    first_op = ledger.submitted[0][0]
    ledger.on_get = lambda op: {"operation_id": op, "state": "confirmed", "tx_hash": TX, "block_number": 9,
                                "confirmed_at": "2026-12-10T12:00:00Z"}
    assert retry(client, gateway, draft["draft_id"]).json()["state"] == "available"
    assert len(ledger.submitted) == 2 and ledger.submitted[1][0] != first_op


# ------------------------------------------------------------------ CA3 un seul worker par tâche
def test_tache_sous_bail_d_un_autre_worker_non_traitee(app, client, gateway):
    draft = new_draft(client, gateway)
    claim(app, draft["draft_id"])
    assert app.state.drafts.acquire(draft["draft_id"], "autre-worker", 600, time.time())
    assert worker(app).tick() == []
    app.state.publisher.start(draft["draft_id"], background=False)
    assert app.state.drafts.get(draft["draft_id"])["state"] == "draft"
    assert app.state.ledger_fake.submitted == []
    # Bail expiré (worker arrêté) : la tâche est reprise.
    app.state.publisher.wall = lambda: time.time() + 3600
    assert worker(app).tick() == [draft["draft_id"]]
    assert app.state.drafts.get(draft["draft_id"])["state"] == "available"


def test_deux_workers_simultanes_une_seule_soumission(app, client, gateway):
    ledger = app.state.ledger_fake
    draft = new_draft(client, gateway)
    claim(app, draft["draft_id"])
    inside = threading.Event()
    release = threading.Event()
    slow = ledger.on_submit

    def blocking(op, body):
        inside.set()
        release.wait(5)
        return slow(op, body)

    ledger.on_submit = blocking
    base = app.state.publisher
    others = [Publisher(app.state.drafts, app.state.packet_store, base.directory, ledger, org_id=base.org_id,
                        sleep=lambda _s: None, poll_timeout=0.0) for _ in range(2)]
    first = threading.Thread(target=RecoveryWorker(others[0]).tick)
    first.start()
    assert inside.wait(5)
    assert RecoveryWorker(others[1]).tick() == []  # tâche sous bail : ignorée
    others[1].start(draft["draft_id"], background=False)
    release.set()
    first.join(5)
    assert len(ledger.submitted) == 1
    assert app.state.drafts.get(draft["draft_id"])["state"] == "available"
    assert app.state.drafts.lease(draft["draft_id"]) == (None, None)


# ------------------------------------------------------------------ CA4 preuve confirmée, fichier manquant
def test_preuve_confirmee_fichier_manquant_jamais_disponible_ni_reecrite(app, client, gateway, monkeypatch):
    ledger, store = app.state.ledger_fake, app.state.packet_store
    draft = new_draft(client, gateway)

    def missing(*_a):
        raise StorageError("NOT_FOUND", "version absente")

    real_confirm = store.confirm
    monkeypatch.setattr(store, "confirm", missing)
    done = publish(client, gateway, draft["draft_id"]).json()
    assert done["state"] == "unavailable"
    tx = done["tx"]

    response = retry(client, gateway, draft["draft_id"])  # toujours absent : reste indisponible
    assert response.status_code == 202 and response.json()["state"] == "unavailable"
    assert worker(app).tick() == []  # le worker ne touche pas une preuve confirmée

    monkeypatch.setattr(store, "confirm", real_confirm)  # paquet restauré par l'exploitant
    again = retry(client, gateway, draft["draft_id"]).json()
    assert again["state"] == "available" and again["tx"] == tx
    assert len(ledger.submitted) == 1  # la preuve n'est jamais resoumise ni réécrite


# ------------------------------------------------------------------ relance habilitée
def test_relance_refusee_hors_echec_et_pour_un_lecteur(app, client, gateway):
    draft = new_draft(client, gateway)
    assert retry(client, gateway, draft["draft_id"]).status_code == 409  # brouillon non publié
    publish(client, gateway, draft["draft_id"])
    assert retry(client, gateway, draft["draft_id"]).status_code == 409  # déjà disponible
    assert retry(client, gateway, draft["draft_id"], role="reader").status_code == 403
    assert retry(client, gateway, str(uuid.uuid4())).status_code == 404
    assert read(client, gateway, draft["draft_id"]).json()["state"] == "available"
