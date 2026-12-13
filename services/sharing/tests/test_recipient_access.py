"""US-040: real packets/RSA envelopes and signed exchange, scripted chain receipts."""
from __future__ import annotations

import base64
import json
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway

from app import envelopes, main, packets
from app.directory import DirectoryUnavailable, RecipientRejected, VerifiedKey, fingerprint
from app.publications import LedgerRejected, LedgerUnavailable
from app.recipient_access import AccessStore, RecipientAccess
from tests.test_drafts import FILTERED, ORG_A, ROOT
from tests.test_exchange import CHAIN_ID, ORG_B, ORG_C, PUB, RSA, Chain, Directory, get, path, publish
from tests.test_withdrawals import Ledger

URL = f"/api/v1/sharing/publications/{PUB}/versions/1/recipients"
C_KEY = rsa.generate_private_key(public_exponent=65537, key_size=3072)


class AccessLedger(Ledger):
    def get(self, operation_id):
        task = super().get(operation_id)
        if task and self.state == "failed":
            task.pop("tx_hash", None)  # échec définitif avant signature/envoi
        return task


class AccessDirectory(Directory):
    def verify(self, org):
        if self.down:
            raise DirectoryUnavailable("indisponible")
        if org == ORG_C:
            public = C_KEY.public_key()
            return VerifiedKey(org, "Organisation C", "c-enc-2026", fingerprint(public), public)
        return super().verify(org)


@pytest.fixture
def app(monkeypatch, tmp_path):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("CHAIN_ID", str(CHAIN_ID))
    monkeypatch.setenv("PUBLICATION_RECOVERY_INTERVAL", "0")
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    application = main.create_app(directory=AccessDirectory(), chain=Chain(), ledger=AccessLedger(),
                                  keyring=lambda: envelopes.KeyRing(ORG_A, {f"{ORG_A[2]}-enc-2026": RSA[ORG_A]}))
    application.state.gateway = gateway
    application.state.chain.statuses[ORG_A] = "active"
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def auth(app, role="contributor", org=ORG_A):
    return app.state.gateway.headers(role, "sharing", org_id=org)


def change(app, client, recipients=(ORG_B, ORG_C), key=None, role="contributor", org=ORG_A, url=URL):
    return client.put(url, json={"recipients": list(recipients)}, headers={
        **auth(app, role, org), "Idempotency-Key": key or str(uuid.uuid4())})


def confirm(app, recipients):
    app.state.publisher.ledger.state = "confirmed"
    app.state.chain.proofs[(PUB, 1)]["recipients"] = list(recipients)


def test_grant_c_requires_confirmed_right_and_delivers_compatible_envelope(app, client):
    digest = publish(app)
    original = app.state.packet_store.get(PUB, 1)
    task = change(app, client).json()
    assert task["state"] == "submitted"
    assert "envelopes" not in task and "wrapped_key" not in json.dumps(task)
    assert app.state.publisher.ledger.submitted[0][1] == {
        "action": "update_recipients", "publication_id": PUB, "version": 1, "recipients": sorted([ORG_B, ORG_C])}
    for kind in ("package", "key-envelope"):
        assert get(client, ORG_C, path(kind)).status_code == 403
    assert get(client, ORG_B, path("key-envelope")).status_code == 200
    assert client.get(URL, headers=auth(app, "reader")).json()["recipients"] == [ORG_B]

    confirm(app, [ORG_B, ORG_C])
    # L'échange peut suivre le reçu même si l'utilisateur n'a pas encore actualisé l'écran.
    response = get(client, ORG_C, path("key-envelope"))
    assert response.status_code == 200, response.text
    env = envelopes.Envelope.from_manifest_entry(response.json(), publication_id=PUB, version=1)
    key = envelopes.KeyRing(ORG_C, {"c-enc-2026": C_KEY}).unwrap(env)
    received = get(client, ORG_C, path()).content
    clear = packets.open_packet(received, key, packets.PacketContext(PUB, 1, ORG_A), expected_sha256=digest)
    assert clear["content"] == FILTERED and received == original.blob
    assert app.state.packet_store.get(PUB, 1) == original
    policy = client.get(URL, headers=auth(app)).json()
    assert policy["operation"]["state"] == "confirmed" and policy["operation"]["tx"]["block_number"] == 77
    wrong_version = envelopes.Envelope.from_manifest_entry(response.json(), publication_id=PUB, version=2)
    with pytest.raises(packets.PacketError):
        envelopes.KeyRing(ORG_C, {"c-enc-2026": C_KEY}).unwrap(wrong_version)


def test_revoke_b_preserves_ciphertext_and_refuses_both_endpoints(app, client):
    publish(app)
    change(app, client)
    confirm(app, [ORG_B, ORG_C])
    client.get(URL, headers=auth(app))
    app.state.publisher.ledger.state = "submitted"
    # Retirer un droit ne demande aucune clé privée (ni rechiffrement).
    app.state.receiver.keyring = lambda: pytest.fail("Un retrait ne doit pas déchiffrer")
    response = change(app, client, recipients=[ORG_C])
    assert response.status_code == 202
    assert get(client, ORG_B, path("key-envelope")).status_code == 200
    confirm(app, [ORG_C])
    for kind in ("package", "key-envelope"):
        assert get(client, ORG_B, path(kind)).status_code == 403
        assert get(client, ORG_C, path(kind)).status_code == 200
    assert app.state.packet_store.get(PUB, 1).state == "confirmed"


@pytest.mark.parametrize("state", ["failed", "reverted"])
def test_failed_transaction_keeps_previous_rights_and_allows_new_attempt(app, client, state):
    publish(app)
    change(app, client)
    app.state.publisher.ledger.state = state
    policy = client.get(URL, headers=auth(app)).json()
    assert policy["operation"]["state"] == state and policy["recipients"] == [ORG_B]
    for kind in ("package", "key-envelope"):
        assert get(client, ORG_C, path(kind)).status_code == 403
        assert get(client, ORG_B, path(kind)).status_code == 200
    assert change(app, client).status_code == 202


def test_storage_failure_never_submits_a_right(app, client, monkeypatch):
    publish(app)

    def unavailable(_):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(app.state.recipient_access.store, "claim", unavailable)
    assert change(app, client).status_code == 500
    assert not app.state.publisher.ledger.submitted
    assert get(client, ORG_C, path("key-envelope")).status_code == 403


def test_unavailable_producer_key_or_packet_prevents_submission(app, client, monkeypatch):
    publish(app)
    monkeypatch.setattr(app.state.receiver, "keyring", lambda: envelopes.KeyRing(ORG_A, {}))
    assert change(app, client).status_code == 410
    assert not app.state.publisher.ledger.submitted


def test_packet_hash_mismatch_prevents_submission(app, client):
    publish(app)
    app.state.chain.proofs[(PUB, 1)]["ciphertext_hash"] = "0x" + "ff" * 32
    assert change(app, client).status_code == 410
    assert not app.state.publisher.ledger.submitted


def test_decryptable_but_wrong_producer_key_never_grants_access(app, client):
    publish(app)
    context = packets.PacketContext(PUB, 1, ORG_A)
    # OAEP valide, mais cette clé AES n'authentifie pas le paquet : aucun droit ne doit être signé.
    wrong = envelopes.wrap_for_draft(
        packets.ContentKey(bytes(32)), context, draft_recipients=[ORG_C],
        recipient_keys={ORG_C: app.state.directory.verify(ORG_C)}, producer_key=app.state.directory.verify(ORG_A))
    producer = next(env for env in wrong if env.org_id == ORG_A)
    meta_file = app.state.packet_store._version_dir(PUB, 1) / "meta.json"
    meta = json.loads(meta_file.read_text())
    meta["envelopes"][ORG_A] = base64.b64encode(producer.wrapped_key).decode()
    meta_file.write_text(json.dumps(meta))
    assert change(app, client).status_code == 410
    assert not app.state.publisher.ledger.submitted


def test_directory_failure_or_unverified_recipient_prevents_submission(app, client, monkeypatch):
    publish(app)
    app.state.directory.down = True
    assert change(app, client).status_code == 503

    def refused(_):
        raise RecipientRejected("non admise")

    monkeypatch.setattr(app.state.directory, "verify", refused)
    assert change(app, client).status_code == 422
    assert not app.state.publisher.ledger.submitted


def test_idempotency_order_independent_and_body_conflict(app, client):
    publish(app)
    operation = str(uuid.uuid4())
    first = change(app, client, key=operation)
    replay = change(app, client, recipients=[ORG_C, ORG_B], key=operation)
    assert first.status_code == replay.status_code == 202
    assert replay.headers["Idempotency-Replayed"] == "true"
    assert replay.json()["operation_id"] == first.json()["operation_id"]
    conflict = change(app, client, recipients=[ORG_C], key=operation)
    assert conflict.status_code == 409 and conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert len(app.state.publisher.ledger.submitted) == 1
    assert change(app, client).status_code == 409


def test_duplicate_concurrent_request_submits_once(app):
    publish(app)
    operation = str(uuid.uuid4())
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: app.state.recipient_access.request(
            PUB, 1, sorted([ORG_B, ORG_C]), operation), range(3)))
    assert sum(started for _, started in results) == 1
    assert len(app.state.publisher.ledger.submitted) == 1


def test_unknown_send_is_resumed_with_same_operation_and_persisted_envelope(app, client):
    publish(app)
    ledger = app.state.publisher.ledger
    ledger.submit_error = LedgerUnavailable("timeout")
    task = change(app, client).json()
    assert task["state"] == "pending"
    stored = app.state.recipient_access.store.get(task["operation_id"])["envelopes"]
    ledger.submit_error, ledger.known = None, False
    policy = client.get(URL, headers=auth(app)).json()
    assert policy["operation"]["state"] == "submitted"
    assert ledger.submitted[0][0] == task["operation_id"]
    assert app.state.recipient_access.store.get(task["operation_id"])["envelopes"] == stored


def test_explicit_rejection_does_not_confirm_or_activate_envelope(app, client):
    publish(app)
    app.state.publisher.ledger.submit_error = LedgerRejected("ACCESS_DENIED")
    task = change(app, client).json()
    assert task["state"] == "failed" and "tx" not in task
    assert app.state.recipient_access.store.envelope(PUB, 1, ORG_C) is None


def test_failed_send_with_signed_hash_remains_unknown_until_receipt(app, client, monkeypatch):
    publish(app)
    task = change(app, client).json()
    ledger = app.state.publisher.ledger
    receipt = ledger.get(task["operation_id"])
    receipt["state"] = "failed"  # le nœud peut avoir reçu l'envoi malgré l'erreur réseau
    monkeypatch.setattr(ledger, "get", lambda _: receipt)
    assert client.get(URL, headers=auth(app)).json()["operation"]["state"] == "submitted"
    assert change(app, client).status_code == 409
    assert get(client, ORG_C, path("key-envelope")).status_code == 403


@pytest.mark.parametrize("bad", ["operation_id", "tx_hash", "block_number", "confirmed_at"])
def test_incomplete_or_mismatched_receipt_never_confirms(app, client, monkeypatch, bad):
    publish(app)
    task = change(app, client).json()
    confirm(app, [ORG_B, ORG_C])
    ledger = app.state.publisher.ledger
    receipt = ledger.get(task["operation_id"])
    receipt[bad] = None
    monkeypatch.setattr(ledger, "get", lambda _: receipt)
    assert client.get(URL, headers=auth(app)).json()["operation"]["state"] == "submitted"
    assert get(client, ORG_C, path("key-envelope")).status_code == 410


def test_restart_retains_prepared_envelope_and_uses_existing_transaction(app, client):
    publish(app)
    task = change(app, client).json()
    manager = app.state.recipient_access
    restarted = RecipientAccess(store=AccessStore(manager.store.path.parent), packets_store=manager.packets,
                                chain=manager.chain, directory=manager.directory, ledger=manager._ledger,
                                keyring=manager.keyring, org_id=ORG_A)
    confirm(app, [ORG_B, ORG_C])
    assert restarted.current(PUB, 1)["operation"]["state"] == "confirmed"
    env = restarted.envelope(PUB, 1, ORG_C)
    assert envelopes.KeyRing(ORG_C, {"c-enc-2026": C_KEY}).unwrap(env)
    assert len(app.state.publisher.ledger.submitted) == 1
    assert restarted.store.get(task["operation_id"])["state"] == "confirmed"


def test_other_producer_or_role_or_organization_cannot_change_policy(app, client):
    publish(app)
    assert change(app, client, role="reader").status_code == 403
    assert change(app, client, org=ORG_B).status_code == 403
    assert client.put(URL, json={"recipients": [ORG_C]}).status_code == 401
    app.state.chain.proofs[(PUB, 1)]["author_org_id"] = ORG_B
    assert change(app, client).status_code == 403
    assert client.get(URL, headers=auth(app)).status_code == 403
    assert not app.state.publisher.ledger.submitted


@pytest.mark.parametrize("body", [None, {}, {"recipients": []}, {"recipients": [ORG_C, ORG_C]},
                                  {"recipients": [ORG_A]}, {"recipients": [True]},
                                  {"recipients": [[]]}, {"recipients": ["0x12"]},
                                  {"recipients": [ORG_C], "author_org_id": ORG_A}])
def test_invalid_policy_is_rejected_before_sending(app, client, body):
    publish(app)
    response = client.put(URL, json=body, headers={**auth(app), "Idempotency-Key": str(uuid.uuid4())})
    assert response.status_code == 422
    assert not app.state.publisher.ledger.submitted


def test_reference_key_status_and_unreachable_registry(app, client):
    publish(app)
    assert client.put(URL, json={"recipients": [ORG_C]}, headers=auth(app)).status_code == 422
    assert change(app, client, url=URL.replace("/1/", "/0/")).status_code == 422
    assert change(app, client, url=URL.replace(PUB, "0x12")).status_code == 422
    assert change(app, client, recipients=[ORG_B]).status_code == 409
    app.state.chain.statuses[ORG_A] = "suspended"
    assert change(app, client).status_code == 403
    app.state.chain.statuses[ORG_A] = "active"
    app.state.chain.proofs[(PUB, 1)]["status"] = "withdrawn"
    assert change(app, client).status_code == 409
    app.state.chain.down = True
    assert change(app, client).status_code == 503
    assert not app.state.publisher.ledger.submitted
