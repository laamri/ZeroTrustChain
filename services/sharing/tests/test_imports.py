"""Tests US-032 (côté partage) : valider l'import d'une réception vérifiée dans le MISP local via CTI."""
from __future__ import annotations

import uuid

import pytest
from ztc_auth import ProblemError

from app import main
from tests.test_drafts import FILTERED, ORG_B
from tests.test_receptions import OP, PUB, app, client, offer, read, start  # noqa: F401 (fixtures)

IMPORT_OP = "9a1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"


class FakeCti:
    """Comme /internal/cti/misp-imports : UUID déterminé par la référence, reprise sans doublon."""

    def __init__(self):
        self.events, self.calls, self.fail = {}, [], None

    def write_import(self, request):
        self.calls.append(request)
        if self.fail:
            raise ProblemError(self.fail)
        clear = request["plaintext"]
        event = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{clear['producer_org_id']}|{clear['publication_id']}|{clear['version']}"))
        already = event in self.events
        self.events.setdefault(event, request)
        return {"misp_event_uuid": event, "already_imported": already}


@pytest.fixture
def cti(app):  # noqa: F811
    fake = FakeCti()
    app.state.cti = fake
    return fake


def confirm(app, client, import_id, role="contributor", op=IMPORT_OP, acceptance=None):  # noqa: F811
    return client.post(f"{main.RECEPTIONS_PATH}/{import_id}/import",
                       json=acceptance,
                       headers={**app.state.gateway.headers(role, "sharing"), "Idempotency-Key": op})


def verified_task(app, client, **kwargs):  # noqa: F811
    offer(app, **{k: v for k, v in kwargs.items() if k in ("version",)})
    task = start(app, client, **kwargs).json()
    assert task["state"] == "verified", task
    return task


def test_import_fidele_avec_references(app, client, cti):  # noqa: F811
    task = verified_task(app, client)
    r = confirm(app, client, task["import_id"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "imported" and body["misp_event_uuid"] in cti.events
    assert r.headers["idempotency-replayed"] == "false" and r.headers["cache-control"] == "no-store"
    sent = cti.calls[0]
    assert sent["plaintext"]["content"] == FILTERED  # snapshot autorisé, intact
    assert sent["plaintext"]["publication_id"] == PUB and sent["plaintext"]["producer_org_id"] == ORG_B
    assert sent["ciphertext_sha256"] == task["verification"]["computed_sha256"]
    assert sent["previous_misp_event_uuid"] is None
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}").json()["misp_event_uuid"] == body["misp_event_uuid"]


def test_deux_demandes_meme_evenement(app, client, cti):  # noqa: F811
    task = verified_task(app, client)
    first = confirm(app, client, task["import_id"]).json()
    again = confirm(app, client, task["import_id"])
    other_key = confirm(app, client, task["import_id"], op="aa1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b")
    assert again.json() == first and other_key.json() == first
    assert again.headers["idempotency-replayed"] == "true"
    assert len(cti.calls) == 1 and len(cti.events) == 1


def test_non_verifiee_aucune_ecriture(app, client, cti):  # noqa: F811
    sealed = offer(app)
    tampered = bytearray(sealed.blob)
    tampered[-3] ^= 1
    app.state.producer.blob = bytes(tampered)
    task = start(app, client).json()
    assert task["state"] == "rejected"
    r = confirm(app, client, task["import_id"])
    assert r.status_code == 409 and cti.calls == []
    assert confirm(app, client, str(uuid.uuid4())).status_code == 404 and cti.calls == []


@pytest.mark.parametrize("role", ["reader", "coordinator"])
def test_role_sans_droit_aucune_ecriture(app, client, cti, role):  # noqa: F811
    task = verified_task(app, client)
    assert confirm(app, client, task["import_id"], role=role).status_code == 403
    assert cti.calls == []


def test_panne_d_ecriture_recuperable_sans_doublon(app, client, cti):  # noqa: F811
    task = verified_task(app, client)
    cti.fail = "MISP_UNREACHABLE"
    r = confirm(app, client, task["import_id"])
    assert r.status_code == 503 and r.json()["code"] == "MISP_UNREACHABLE"
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}").json()["state"] == "verified"  # pas de faux succès
    cti.fail = None
    ok = confirm(app, client, task["import_id"])
    assert ok.status_code == 200 and ok.json()["state"] == "imported" and len(cti.events) == 1


def test_cti_absent_reste_verifie(app, client):  # noqa: F811
    app.state.cti = None
    task = verified_task(app, client)
    assert confirm(app, client, task["import_id"]).status_code == 503
    assert read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}").json()["state"] == "verified"


def test_copie_alteree_aucune_ecriture(app, client, cti, tmp_path):  # noqa: F811
    task = verified_task(app, client)
    stored = tmp_path / "data" / "receptions" / task["import_id"] / "packet.cti1"
    stored.write_bytes(stored.read_bytes()[:-1] + b"\x00")
    assert confirm(app, client, task["import_id"]).status_code == 409 and cti.calls == []


def test_nouvelle_version_liee_a_la_precedente(app, client, cti):  # noqa: F811
    v1 = verified_task(app, client)
    first = confirm(app, client, v1["import_id"]).json()
    v2 = verified_task(app, client, version=2, op="bb1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b")
    second = confirm(app, client, v2["import_id"], op="cc1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
                     acceptance={"accept_update": True, "previous_import_id": v1["import_id"]}).json()
    assert second["previous_import_id"] == v1["import_id"]
    assert cti.calls[1]["previous_misp_event_uuid"] == first["misp_event_uuid"]
    assert second["misp_event_uuid"] != first["misp_event_uuid"]


def test_import_automatique(app, client, cti):  # noqa: F811
    offer(app)
    task = start(app, client, auto_import=True).json()
    assert task["state"] == "imported" and len(cti.calls) == 1


def test_import_automatique_en_panne_reste_verifie(app, client, cti):  # noqa: F811
    cti.fail = "MISP_UNREACHABLE"
    offer(app)
    task = start(app, client, auto_import=True).json()
    assert task["state"] == "verified"
    cti.fail = None
    assert confirm(app, client, task["import_id"]).json()["state"] == "imported"


def test_cle_d_idempotence_obligatoire(app, client, cti):  # noqa: F811
    task = verified_task(app, client)
    r = client.post(f"{main.RECEPTIONS_PATH}/{task['import_id']}/import",
                    headers=app.state.gateway.headers("contributor", "sharing"))
    assert r.status_code == 422 and cti.calls == []
