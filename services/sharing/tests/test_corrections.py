"""US-038: new immutable snapshot/packet, current producer rights, sequence and failure isolation.

Encryption, envelopes, storage and the publication workflow are real. Registry metadata and
transaction receipts are scripted, as in the existing publication tests.
"""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from ztc_auth import ProblemError

from app import envelopes, main, packets
from tests.test_drafts import ATTRS, EVENT, ORG_A, ORG_B, FakeChain
from tests.test_publications import (KEYS, ORG_E, TX, app, client, gateway, headers, new_draft, publish, read, verified)


def v1(app, client, gateway, recipients=(ORG_B,)):
    draft = new_draft(client, gateway, recipients)
    done = publish(client, gateway, draft["draft_id"]).json()
    assert done["state"] == "available"
    app.state.chain.confirm(done)
    return done


def context_url(draft):
    return f"/api/v1/sharing/publications/{draft['publication_id']}/versions/{draft['version']}/correction"


def correction_body(draft, **changes):
    body = {"source_event_uuid": EVENT, "selected_attribute_uuids": ATTRS[:1], "recipients": [ORG_B],
            "previous": {"publication_id": draft["publication_id"], "version": draft["version"]},
            "confirm_recipients": True}
    body.update(changes)
    return body


def correct(client, gateway, draft, *, key=None, role="contributor", **changes):
    return client.post(main.DRAFTS_PATH, json=correction_body(draft, **changes),
                       headers=headers(gateway, role, **{"Idempotency-Key": key or str(uuid.uuid4())}))


def decrypt(app, draft, org=ORG_B):
    stored = app.state.packet_store.get(draft["publication_id"], draft["version"])
    env = envelopes.load_envelope(app.state.packet_store, draft["publication_id"], draft["version"], org)
    key = envelopes.KeyRing(org, {verified(org).kid: KEYS[org]}).unwrap(env)
    return packets.open_packet(stored.blob, key, packets.PacketContext(draft["publication_id"], draft["version"], ORG_A),
                               expected_sha256=draft["ciphertext_sha256"])


def test_v2_uses_fresh_snapshot_new_packet_and_linked_proof_while_v1_stays_immutable(app, client, gateway):
    first = v1(app, client, gateway)
    old_packet = app.state.packet_store.get(first["publication_id"], 1)
    old_preview = app.state.drafts.preview(first["draft_id"])
    app.state.cti.document["Event"]["Attribute"][0]["value"] = "corrected.example.org"
    app.state.cti.document["Event"]["info"] = "Correction locale"
    context = client.get(context_url(first), headers=headers(gateway)).json()
    assert context["previous"] == {"publication_id": first["publication_id"], "version": 1}
    assert context["next_version"] == 2 and context["source_event_uuid"] == EVENT
    response = correct(client, gateway, first)
    assert response.status_code == 201, response.text
    second = response.json()
    assert second["version"] == 2 and second["publication_id"] == first["publication_id"]
    assert app.state.drafts.preview(second["draft_id"])["snapshot"]["Event"]["Attribute"][0]["value"] == "corrected.example.org"
    done = publish(client, gateway, second["draft_id"]).json()
    assert done["state"] == "available" and done["ciphertext_sha256"] != first["ciphertext_sha256"]
    sent = app.state.ledger_fake.submitted[-1][1]
    assert (sent["publication_id"], sent["version"], sent["previous_version"]) == (first["publication_id"], 2, 1)
    assert sent["ciphertext_hash"] == done["ciphertext_sha256"]
    app.state.chain.confirm(done)
    assert app.state.chain.proof(first["publication_id"], 2)["previous_version"] == 1
    assert decrypt(app, done)["content"]["Event"]["Attribute"][0]["value"] == "corrected.example.org"
    assert decrypt(app, first)["content"]["Event"]["Attribute"][0]["value"] != "corrected.example.org"
    assert app.state.packet_store.get(first["publication_id"], 1) == old_packet
    assert app.state.drafts.preview(first["draft_id"]) == old_preview
    assert app.state.exchange.package(ORG_B, first["publication_id"], "1")[1] == old_packet.blob
    assert app.state.packet_store.versions(first["publication_id"]) == [1, 2]
    # Une modification postérieure de MISP n'altère ni V1 ni le nouvel instantané V2.
    app.state.cti.document["Event"]["Attribute"][0]["value"] = "later.example.org"
    assert decrypt(app, done)["content"]["Event"]["Attribute"][0]["value"] == "corrected.example.org"


@pytest.mark.parametrize("ack", [None, False, "true", 1])
def test_explicit_recipient_confirmation_is_required(app, client, gateway, ack):
    first = v1(app, client, gateway)
    before = len(app.state.cti.calls)
    body = correction_body(first)
    if ack is None:
        body.pop("confirm_recipients")
    else:
        body["confirm_recipients"] = ack
    response = client.post(main.DRAFTS_PATH, json=body,
                           headers=headers(gateway, **{"Idempotency-Key": str(uuid.uuid4())}))
    assert response.status_code == 422 and response.json()["errors"][0]["pointer"] == "/confirm_recipients"
    assert len(app.state.cti.calls) == before


def test_current_recipients_are_reused_and_changed_policy_requires_reconfirmation(app, client, gateway):
    first = v1(app, client, gateway, recipients=(ORG_B, ORG_E))
    app.state.chain.proofs[(first["publication_id"], 1)]["recipients"] = [ORG_B]
    context = client.get(context_url(first), headers=headers(gateway)).json()
    assert context["recipients"] == [ORG_B]
    assert correct(client, gateway, first, recipients=[ORG_B, ORG_E]).status_code == 409
    assert correct(client, gateway, first).status_code == 201


def test_correction_reuses_recipient_change_confirmed_by_us040(app, client, gateway):
    first = v1(app, client, gateway)
    original_packet = app.state.packet_store.get(first["publication_id"], 1)
    app.state.receiver.keyring = lambda: envelopes.KeyRing(ORG_A, {verified(ORG_A).kid: KEYS[ORG_A]})
    policy = f"/api/v1/sharing/publications/{first['publication_id']}/versions/1/recipients"
    granted = client.put(policy, json={"recipients": [ORG_B, ORG_E]}, headers=headers(
        gateway, **{"Idempotency-Key": str(uuid.uuid4())}))
    assert granted.status_code == 202, granted.text
    app.state.chain.proofs[(first["publication_id"], 1)]["recipients"] = [ORG_B, ORG_E]
    assert client.get(policy, headers=headers(gateway)).json()["operation"]["state"] == "confirmed"
    context = client.get(context_url(first), headers=headers(gateway)).json()
    assert set(context["recipients"]) == {ORG_B, ORG_E}
    second = correct(client, gateway, first, recipients=context["recipients"]).json()
    done = publish(client, gateway, second["draft_id"]).json()
    assert done["state"] == "available"
    assert set(app.state.ledger_fake.submitted[-1][1]["recipients"]) == {ORG_B, ORG_E}
    assert decrypt(app, done, ORG_E)["publication_id"] == first["publication_id"]
    assert app.state.packet_store.get(first["publication_id"], 1) == original_packet


def test_only_producer_and_own_organization_can_correct(app, client, gateway):
    first = v1(app, client, gateway)
    assert client.get(context_url(first), headers=headers(gateway, "reader")).status_code == 403
    assert correct(client, gateway, first, role="reader").status_code == 403
    assert client.get(context_url(first)).status_code == 401
    forged = gateway.headers("contributor", "sharing", org_id=ORG_B)
    assert client.get(context_url(first), headers=forged).status_code == 403
    app.state.chain.proofs[(first["publication_id"], 1)]["author_org_id"] = ORG_B
    assert correct(client, gateway, first).status_code == 403
    assert client.get(context_url(first), headers=headers(gateway)).status_code == 403
    assert len(app.state.ledger_fake.submitted) == 1


def test_unconfirmed_previous_and_unrelated_source_are_rejected(app, client, gateway):
    local = new_draft(client, gateway)
    assert correct(client, gateway, local).status_code == 404
    assert client.get(context_url(local), headers=headers(gateway)).status_code == 404
    first = v1(app, client, gateway)
    before = len(app.state.cti.calls)
    response = correct(client, gateway, first, source_event_uuid=str(uuid.uuid4()))
    assert response.status_code == 422 and len(app.state.cti.calls) == before


def test_stale_sequence_and_concurrent_corrections_are_rejected(app, client, gateway):
    first = v1(app, client, gateway)
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(lambda _: correct(client, gateway, first), range(3)))
    assert sorted(r.status_code for r in responses) == [201, 409, 409]
    second = next(r.json() for r in responses if r.status_code == 201)
    assert client.get(context_url(first), headers=headers(gateway)).json()["correction"]["draft_id"] == second["draft_id"]
    # Une V2 locale non confirmée ne permet pas de préparer V3.
    assert correct(client, gateway, second).status_code == 404
    app.state.chain.confirm(second)
    assert correct(client, gateway, first).status_code == 409
    assert client.get(context_url(first), headers=headers(gateway)).status_code == 409


def test_idempotent_replay_still_returns_same_v2_after_confirmation(app, client, gateway):
    first = v1(app, client, gateway)
    operation = str(uuid.uuid4())
    second = correct(client, gateway, first, key=operation).json()
    done = publish(client, gateway, second["draft_id"]).json()
    app.state.chain.confirm(done)
    replay = correct(client, gateway, first, key=operation)
    assert replay.status_code == 200 and replay.json()["draft_id"] == second["draft_id"]
    assert replay.headers["Idempotency-Replayed"] == "true"
    assert correct(client, gateway, first, key=operation, selected_attribute_uuids=ATTRS).status_code == 409
    assert len(app.state.ledger_fake.submitted) == 2


@pytest.mark.parametrize("failure", ["revert", "storage", "changed_recipients", "newer_version", "unreachable"])
def test_failed_v2_preserves_available_v1(app, client, gateway, monkeypatch, failure):
    first = v1(app, client, gateway)
    second = correct(client, gateway, first).json()
    before = app.state.packet_store.get(first["publication_id"], 1)
    if failure == "revert":
        app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "reverted", "tx_hash": TX}
    elif failure == "storage":
        from app.storage import StorageError

        def full(*_args, **_kwargs):
            raise StorageError("INTERNAL", "espace disque insuffisant")
        monkeypatch.setattr(app.state.packet_store, "put", full)
    elif failure == "changed_recipients":
        app.state.chain.proofs[(first["publication_id"], 1)]["recipients"] = [ORG_E]
    elif failure == "newer_version":
        app.state.chain.confirm(second)
    else:
        app.state.chain.down = True
    failed = publish(client, gateway, second["draft_id"]).json()
    assert failed["state"] == "failed", failed
    assert read(client, gateway, first["draft_id"]).json()["state"] == "available"
    assert app.state.packet_store.get(first["publication_id"], 1) == before
    if failure != "revert":
        assert len(app.state.ledger_fake.submitted) == 1
    assert app.state.packet_store.versions(first["publication_id"]) == [1]


def test_pending_v2_does_not_change_v1_and_reuses_known_transaction(app, client, gateway):
    first = v1(app, client, gateway)
    second = correct(client, gateway, first).json()
    app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "submitted", "tx_hash": TX}
    pending = publish(client, gateway, second["draft_id"]).json()
    assert pending["state"] == "submitted"
    assert read(client, gateway, first["draft_id"]).json()["state"] == "available"
    assert client.get(context_url(first), headers=headers(gateway)).json()["correction"]["state"] == "submitted"
    # Le registre peut déjà contenir V2 au moment où arrive son reçu : on suit la transaction existante.
    app.state.chain.confirm(pending)
    app.state.ledger_fake.on_get = lambda op: {"operation_id": op, "state": "confirmed", "tx_hash": TX,
                                             "block_number": 44, "confirmed_at": "2026-12-13T16:00:00Z"}
    assert read(client, gateway, second["draft_id"]).json()["state"] == "available"
    assert len(app.state.ledger_fake.submitted) == 2


def test_unreachable_registry_or_withdrawn_version_never_prepares_correction(app, client, gateway):
    first = v1(app, client, gateway)
    app.state.chain.down = True
    assert correct(client, gateway, first).status_code == 503
    app.state.chain.down = False
    app.state.chain.proofs[(first["publication_id"], 1)]["status"] = "withdrawn"
    assert correct(client, gateway, first).status_code == 409
    assert client.get(context_url(first).replace("/1/", "/0/"), headers=headers(gateway)).status_code == 422


def test_unreadable_next_version_is_not_treated_as_missing(app, client, gateway, monkeypatch):
    first = v1(app, client, gateway)
    proof = app.state.chain.proof(first["publication_id"], 1)

    def ambiguous(_pub, version):
        if version == 1:
            return proof
        raise ProblemError("CHAIN_UNREACHABLE")
    monkeypatch.setattr(app.state.chain, "proof", ambiguous)
    assert correct(client, gateway, first).status_code == 503
