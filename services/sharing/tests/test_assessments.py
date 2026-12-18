"""US-044: actual crypto/store/signed exchange and API; chain and directory are controlled doubles."""
import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from ztc_auth.exchange import sign_headers
from ztc_auth import ProblemError

from app import assessments, envelopes, packets, schemas
from app.storage import StorageError
from app.publications import LedgerRejected, LedgerUnavailable
from tests.test_receptions import (app, client, offer, start as receive, verified, PUB, TX, RSA,
                                   ORG_A, ORG_B, ORG_C)

JUSTIFICATION = "SYNTHETIC-ASSESSMENT-CANARY : observation indépendante, indicateur encore indéterminé."
USER = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"


class Ledger:
    def __init__(self):
        self.tasks, self.calls, self.bodies, self.assessed = {}, [], [], []
        self.state, self.unknown, self.rejected = "submitted", False, False

    def get(self, operation):
        if self.unknown:
            raise LedgerUnavailable()
        return self.tasks.get(operation)

    def submit(self, operation, body):
        self.calls.append(operation); self.bodies.append(body)
        if self.rejected:
            raise LedgerRejected("ACCESS_DENIED")
        task = self.tasks[operation] = dict(operation_id=operation, state=self.state, tx_hash=TX)
        if self.state == "confirmed":
            self.confirm(operation)
        return task

    def confirm(self, operation):
        self.tasks[operation].update(state="confirmed", block_number=12, confirmed_at="2026-12-18T12:00:00Z")
        body = self.bodies[-1]
        self.assessed[:] = [{k: body[k] for k in ("publication_id", "version", "verdict", "confidence", "justification_sha256")} |
                           dict(assessor_org_id=ORG_A, created_at="2026-12-18T12:00:00Z")]


@pytest.fixture
def ready(app, client):
    offer(app)
    response = receive(app, client)
    assert response.status_code == 202, response.text
    assert response.json()["state"] == "verified"
    app.state.publisher.ledger = Ledger()
    app.state.chain.history = lambda pub: {"assessments": app.state.publisher.ledger.assessed}
    app.state.directory.verify = verified
    signing = {org: ed25519.Ed25519PrivateKey.generate() for org in (ORG_B, ORG_C)}
    entry = app.state.directory.entry
    def directory_entry(org):
        data = entry(org) if org == ORG_B else {"org_id": org, "status": "active"}
        if org in signing:
            import base64
            data["request_signing_keys"] = [dict(kid="sig-2026", alg="Ed25519", not_before="2026-01-01T00:00:00Z",
                public_key=base64.urlsafe_b64encode(signing[org].public_key().public_bytes_raw()).decode().rstrip("="))]
        return data
    app.state.directory.entry = directory_entry
    app.state.assessment_signing = signing
    return app.state.assessments


def request_body(**extra):
    return dict(publication_id=PUB, version=1, verdict="doubtful", confidence=35, justification=JUSTIFICATION) | extra


def send(app, client, operation=None, role="contributor", **extra):
    return client.post(assessments.BASE, json=request_body(**extra),
        headers={**app.state.gateway.headers(role, "sharing", user_id=USER), "Idempotency-Key": operation or str(uuid.uuid4())})


def read(app, client, operation, suffix=""):
    return client.get(assessments.BASE + "/" + operation + suffix, headers=app.state.gateway.headers("reader", "sharing"))


def exchange(app, client, org, kind="package"):
    target = assessments.EXCHANGE.format(publication_id=PUB, version=1) + "/" + kind
    headers = sign_headers(app.state.assessment_signing[org], chain_id=20261, org_id=org, kid="sig-2026",
                           recipient_org_id=ORG_A, method="GET", target=target)
    return client.get(target, headers=headers)


def test_confirmed_assessment_attribution_and_encrypted_producer_access(app, client, ready, caplog):
    app.state.publisher.ledger.state = "confirmed"
    response = send(app, client)
    assert response.status_code == 202, response.text
    task = response.json()
    assert task["state"] == "confirmed" and task["assessor_org_id"] == ORG_A
    assert not schemas.errors("assessment-task.schema.json", task)
    assert response.headers["cache-control"] == "no-store"
    blob = exchange(app, client, ORG_B).content
    assert packets.fingerprint(blob) == task["justification_sha256"]
    assert JUSTIFICATION.encode() not in blob
    entry = exchange(app, client, ORG_B, "key-envelope").json()
    assert entry["org_id"] == ORG_B
    key = envelopes.KeyRing(ORG_B, {entry["kid"]: RSA[ORG_B]}).unwrap(
        envelopes.Envelope.from_manifest_entry(entry, publication_id=PUB, version=1))
    clear = packets.open_packet(blob, key, packets.PacketContext(PUB, 1, ORG_A), task["justification_sha256"],
                                profile=assessments.PROFILE)
    assert clear["content"]["justification"] == JUSTIFICATION
    # An assessment cannot be mistaken for the original event plaintext profile.
    with pytest.raises(packets.PacketError):
        packets.open_packet(blob, key, packets.PacketContext(PUB, 1, ORG_A), task["justification_sha256"])
    opened = read(app, client, task["operation_id"], "/justification")
    assert opened.status_code == 200, opened.text
    assert opened.json()["justification"] == JUSTIFICATION
    assert JUSTIFICATION not in caplog.text
    for path in ready.store.root.iterdir():
        if path.is_file(): assert JUSTIFICATION.encode() not in path.read_bytes()
    assert JUSTIFICATION not in json.dumps(app.state.publisher.ledger.bodies)
    assert "justification" not in task


@pytest.mark.parametrize("extra", [dict(justification=""), dict(justification=" " * 40), dict(verdict="true"),
    dict(confidence=True), dict(confidence=101), dict(version=True), dict(version=0), dict(author_org_id=ORG_C),
    dict(justification="x" * 4001)])
def test_invalid_request_never_submits(app, client, ready, extra):
    assert send(app, client, **extra).status_code == 422
    assert app.state.publisher.ledger.calls == []


def test_unauthorized_role_and_missing_reception(app, client, ready):
    assert send(app, client, role="reader").status_code == 403
    assert send(app, client, role="coordinator").status_code == 403
    app.state.receiver.store.recent = lambda *args: []
    assert send(app, client).status_code == 403
    assert app.state.publisher.ledger.calls == []


def test_removed_access_and_withdrawn_version_are_refused(app, client, ready):
    proof = app.state.chain.proofs[(PUB, 1)]
    proof["recipients"] = [ORG_C]
    assert send(app, client).status_code == 404
    proof["recipients"] = [ORG_A]; proof["status"] = "withdrawn"
    assert send(app, client).status_code == 410
    assert app.state.publisher.ledger.calls == []


def test_tampered_received_copy_cannot_be_assessed(app, client, ready):
    row = app.state.receiver.store.recent(PUB, 1)[0]
    material = app.state.receiver.store._dir(row["import_id"]) / "packet.cti1"
    material.write_bytes(b"corrupted")
    assert send(app, client).status_code == 409
    assert app.state.publisher.ledger.calls == []


def test_pending_and_revert_never_expose_justification(app, client, ready):
    response = send(app, client)
    operation = response.json()["operation_id"]
    assert response.json()["state"] == "submitted"
    assert read(app, client, operation, "/justification").status_code == 404
    assert exchange(app, client, ORG_B).status_code == 404
    app.state.publisher.ledger.tasks[operation]["state"] = "reverted"
    assert read(app, client, operation).json()["state"] == "reverted"
    assert exchange(app, client, ORG_B, "key-envelope").status_code == 404
    with pytest.raises(StorageError): ready.material.get(PUB, 1)


def test_failed_storage_never_sends_transaction(app, client, ready, monkeypatch):
    def fail(*args, **kwargs): raise StorageError("INTERNAL", "sensitive backend path")
    monkeypatch.setattr(ready.material, "put", fail)
    response = send(app, client)
    assert response.status_code == 202, response.text
    assert response.json()["state"] == "failed"
    assert "sensitive" not in response.text
    assert app.state.publisher.ledger.calls == []


def test_direct_ledger_refusal_is_terminal(app, client, ready):
    app.state.publisher.ledger.rejected = True
    response = send(app, client)
    assert response.json()["state"] == "failed"
    assert read(app, client, response.json()["operation_id"], "/justification").status_code == 404


def test_replay_conflict_and_second_logical_assessment(app, client, ready):
    operation = str(uuid.uuid4())
    first = send(app, client, operation).json()
    replay = send(app, client, operation)
    assert replay.status_code == 200 and replay.headers["idempotency-replayed"] == "true"
    assert replay.json()["justification_sha256"] == first["justification_sha256"]
    assert send(app, client, operation, confidence=75).status_code == 409
    assert send(app, client).status_code == 409
    assert app.state.publisher.ledger.calls == [operation]


def test_restart_follows_same_task_and_receipt(app, client, ready):
    operation = send(app, client).json()["operation_id"]
    restarted = assessments.Assessments(ready.store.root.parent, org_id=ORG_A, chain=app.state.chain,
        directory=app.state.directory, receiver=app.state.receiver, ledger=lambda: app.state.publisher.ledger)
    app.state.assessments = restarted
    app.state.publisher.ledger.confirm(operation)
    task = read(app, client, operation).json()
    assert task["state"] == "confirmed" and task["tx"]["block_number"] == 12
    assert app.state.publisher.ledger.calls == [operation]


def test_unknown_submission_result_reuses_exact_operation_and_packet(app, client, ready):
    ledger = app.state.publisher.ledger
    original = ledger.submit
    def lost_reply(operation, body):
        original(operation, body)
        raise LedgerUnavailable()
    ledger.submit = lost_reply
    response = send(app, client)
    task = response.json(); operation = task["operation_id"]
    assert task["state"] == "pending" and task["failure"] == "RESULT_PENDING"
    ledger.confirm(operation)
    observed = read(app, client, operation).json()
    assert observed["state"] == "confirmed" and observed["justification_sha256"] == task["justification_sha256"]
    assert ledger.calls == [operation]


def test_c_and_revoked_access_cannot_receive_protected_detail(app, client, ready):
    app.state.publisher.ledger.state = "confirmed"
    send(app, client)
    for kind in ("package", "key-envelope"):
        assert exchange(app, client, ORG_C, kind).status_code == 404
    app.state.chain.proofs[(PUB, 1)]["recipients"] = [ORG_C]
    assert exchange(app, client, ORG_B).status_code == 404


def test_chain_hash_mismatch_and_unavailable_registry_fail_closed(app, client, ready):
    app.state.publisher.ledger.state = "confirmed"
    task = send(app, client).json()
    app.state.publisher.ledger.assessed[0]["justification_sha256"] = "0x" + "99" * 32
    assert read(app, client, task["operation_id"], "/justification").status_code == 503
    assert exchange(app, client, ORG_B).status_code == 503
    app.state.chain.down = True
    assert exchange(app, client, ORG_B).status_code == 503


def test_malformed_receipt_does_not_claim_confirmation(app, client, ready):
    task = send(app, client).json()
    app.state.publisher.ledger.tasks[task["operation_id"]] = dict(operation_id=task["operation_id"], state="confirmed", tx_hash=TX)
    assert read(app, client, task["operation_id"]).json()["state"] != "confirmed"


def test_two_workers_reserve_only_one_logical_assessment(app, client, ready):
    other = assessments.Assessments(ready.store.root.parent, org_id=ORG_A, chain=app.state.chain,
        directory=app.state.directory, receiver=app.state.receiver, ledger=lambda: app.state.publisher.ledger)
    def run(service):
        try:
            return service.request(str(uuid.uuid4()), request_body(), USER)[0]["state"]
        except ProblemError as error:
            return error.code
    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(run, (ready, other)))
    assert sorted(outcomes) == ["CONFLICT", "submitted"]
    assert len(app.state.publisher.ledger.calls) == 1


def test_same_key_from_another_user_is_refused(app, client, ready):
    operation = send(app, client).json()["operation_id"]
    response = client.post(assessments.BASE, json=request_body(), headers={
        **app.state.gateway.headers("contributor", "sharing", user_id=str(uuid.uuid4())), "Idempotency-Key": operation})
    assert response.status_code == 409


def test_own_task_survives_page_reload_lookup(app, client, ready):
    task = send(app, client).json()
    response = client.get(assessments.BASE, params=dict(publication_id=PUB, version=1),
                          headers=app.state.gateway.headers("reader", "sharing"))
    assert response.status_code == 200 and response.json()["operation_id"] == task["operation_id"]
    assert "justification" not in response.json()


def test_local_packet_corrupted_before_receipt_never_becomes_confirmed_task(app, client, ready):
    task = send(app, client).json()
    (ready.material.packets / PUB / '1' / 'packet.cti1').write_bytes(b'corrupt')
    app.state.publisher.ledger.confirm(task['operation_id'])
    observed = read(app, client, task['operation_id']).json()
    assert observed['state'] == 'submitted' and observed['failure'] == 'RESULT_PENDING'
    assert read(app, client, task['operation_id'], '/justification').status_code == 404
