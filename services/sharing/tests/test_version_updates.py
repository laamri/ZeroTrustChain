"""US-042: compare verified snapshots, explicit acceptance, current access and linked idempotent import."""
import copy
import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from app import envelopes, packets, main
from tests.test_imports import app, client, cti, confirm, verified_task
from tests.test_receptions import PUB, ORG_A, ORG_B, seal, start, read
from tests.test_drafts import FILTERED


def compare(app, client, task, role="reader"):
    return read(app, client, f"{main.RECEPTIONS_PATH}/{task['import_id']}/comparison", role)


def prepare_update(app, client, cti):
    first = verified_task(app, client)
    imported = confirm(app, client, first["import_id"]).json()
    # Local observations belong to the recipient's MISP; they are absent from the producer snapshot.
    cti.events[imported["misp_event_uuid"]]["local_observation"] = "Analyse locale à conserver"
    before = copy.deepcopy(cti.events[imported["misp_event_uuid"]])
    content = copy.deepcopy(FILTERED)
    content["Event"]["info"] = "Correction du producteur"
    content["Event"]["Attribute"][0]["value"] = "corrected.example.org"
    content["Event"]["Attribute"][0]["to_ids"] = False
    removed = content["Event"]["Attribute"].pop()
    content["Event"]["Attribute"].append({**removed, "uuid": str(uuid.uuid4()), "value": "198.51.100.10"})
    sealed, envs = seal(version=2, content=content)
    app.state.producer.blob, app.state.producer.envelope = sealed.blob, envs[ORG_A]
    app.state.chain.proofs[(PUB, 2)] = {**app.state.chain.proofs[(PUB, 1)], "version": 2,
                                       "previous_version": 1, "ciphertext_hash": sealed.ciphertext_sha256}
    task = start(app, client, version=2, op=str(uuid.uuid4())).json()
    assert task["state"] == "verified"
    return first, imported, before, task


def accept(first):
    return {"accept_update": True, "previous_import_id": first["import_id"]}


def test_comparison_and_accepted_update_preserve_local_analysis(app, client, cti):
    first, imported, before, second = prepare_update(app, client, cti)
    response = compare(app, client, second)
    assert response.status_code == 200, response.text
    view = response.json()
    assert view["requires_acceptance"] and view["scope"] == "producer_snapshots"
    assert view["previous"]["misp_event_uuid"] == imported["misp_event_uuid"]
    changes = view["changes"]
    assert changes["fields"][0]["field"] == "info"
    assert len(changes["attributes"]["added"]) == len(changes["attributes"]["removed"]) == len(changes["attributes"]["changed"]) == 1
    assert changes["attributes"]["changed"][0]["after"]["value"] == "corrected.example.org"
    assert "Analyse locale à conserver" not in response.text  # compare producer snapshots, not recipient annotations
    assert confirm(app, client, second["import_id"]).status_code == 409
    done = confirm(app, client, second["import_id"], acceptance=accept(first))
    assert done.status_code == 200, done.text
    assert done.json()["previous_import_id"] == first["import_id"]
    assert done.json()["misp_event_uuid"] != imported["misp_event_uuid"]
    assert cti.calls[-1]["previous_misp_event_uuid"] == imported["misp_event_uuid"]
    assert cti.events[imported["misp_event_uuid"]] == before
    assert confirm(app, client, second["import_id"], acceptance=accept(first)).json() == done.json()
    assert len(cti.events) == len(cti.calls) == 2


@pytest.mark.parametrize("body,status", [({"accept_update": False}, 422),
    ({"accept_update": True, "previous_import_id": "bad"}, 422),
    ({"accept_update": True, "previous_import_id": str(uuid.uuid4())}, 409)])
def test_acceptance_is_bound_to_imported_base(app, client, cti, body, status):
    first, _, _, second = prepare_update(app, client, cti)
    assert confirm(app, client, second["import_id"], acceptance=body).status_code == status
    assert len(cti.calls) == 1


@pytest.mark.parametrize("reason", ["revoked", "withdrawn", "proof_changed", "packet_changed", "base_changed", "chain_down", "suspended"])
def test_invalid_or_inaccessible_update_cannot_compare_or_import(app, client, cti, reason, monkeypatch):
    first, imported, before, second = prepare_update(app, client, cti)
    if reason == "revoked":
        app.state.chain.proofs[(PUB, 2)]["recipients"] = []
    elif reason == "withdrawn":
        app.state.chain.proofs[(PUB, 2)]["status"] = "withdrawn"
    elif reason == "proof_changed":
        app.state.chain.proofs[(PUB, 2)]["ciphertext_hash"] = "0x" + "a" * 64
    elif reason in ("packet_changed", "base_changed"):
        row = first if reason == "base_changed" else second
        folder = app.state.receiver.store._dir(row["import_id"])
        (folder / "packet.cti1").write_bytes(b"altered")
    elif reason == "suspended":
        monkeypatch.setattr(app.state.chain, "status", lambda _: "suspended")
    else:
        app.state.chain.down = True
    assert compare(app, client, second).status_code in (403, 404, 409, 410, 503)
    # The import itself also rechecks the prior packet when the prior snapshot is the altered one.
    response = confirm(app, client, second["import_id"], acceptance=accept(first))
    assert response.status_code in (403, 404, 409, 410, 503), response.text
    assert len(cti.calls) == 1 and cti.events[imported["misp_event_uuid"]] == before


def test_duplicate_and_concurrent_update_never_creates_another_event(app, client, cti):
    first, _, _, second = prepare_update(app, client, cti)
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(lambda _: confirm(app, client, second["import_id"],
            acceptance=accept(first), op=str(uuid.uuid4())), range(3)))
    assert all(response.status_code == 200 for response in responses)
    assert len({response.json()["misp_event_uuid"] for response in responses}) == 1
    assert len(cti.calls) == 2
    duplicate = start(app, client, version=2, op=str(uuid.uuid4())).json()
    same = confirm(app, client, duplicate["import_id"])
    assert same.status_code == 200 and same.json()["misp_event_uuid"] == responses[0].json()["misp_event_uuid"]
    assert len(cti.calls) == 2


def test_auto_import_does_not_bypass_update_acceptance(app, client, cti):
    first, _, _, _ = prepare_update(app, client, cti)
    task = start(app, client, version=2, auto_import=True, op=str(uuid.uuid4())).json()
    assert task["state"] == "verified" and len(cti.calls) == 1
    assert confirm(app, client, task["import_id"], acceptance=accept(first)).status_code == 200


def test_first_import_and_roles(app, client, cti):
    task = verified_task(app, client)
    assert compare(app, client, task).json()["previous"] is None
    assert compare(app, client, task).json()["requires_acceptance"] is False
    assert compare(app, client, task, role="coordinator").status_code == 403
    assert confirm(app, client, task["import_id"], role="reader").status_code == 403
    assert confirm(app, client, task["import_id"]).status_code == 200
