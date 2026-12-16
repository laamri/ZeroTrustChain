"""US-050: quota admission, read-only planning, reconciliation and concurrent writers."""
from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

import pytest
from ztc_auth import ProblemError

from app.drafts import DraftRequest, DraftStore
from app.maintenance import Maintenance, main
from app.publications import LedgerUnavailable
from app.storage import PacketStore, StorageError, StorageLimits
from test_storage import packet, put, PUB, PRODUCER, ORG_B, TEST_ENVELOPES
from tests.test_publications import app, client, gateway, new_draft, publish

NOW = 2_000_000_000


class Chain:
    def __init__(self, code="NOT_FOUND", proof=None):
        self.code, self.value, self.calls = code, proof, 0

    def proof(self, publication, version):
        self.calls += 1
        if self.code:
            raise ProblemError(self.code)
        return self.value


class Ledger:
    def __init__(self, state="reverted"):
        self.state = state

    def get(self, operation):
        if self.state == "down":
            raise LedgerUnavailable("TEST-SECRET-not-for-diagnostics")
        return {"operation_id": operation, "state": self.state}


def age(path):
    for item in [*path.iterdir(), path]:
        os.utime(item, (NOW - 172800, NOW - 172800))


@pytest.fixture
def prepared(tmp_path):
    store = PacketStore(tmp_path / "private")
    drafts = DraftStore(store.root)
    request = DraftRequest(str(uuid.uuid4()), (str(uuid.uuid4()),), True, True, (ORG_B,), None)
    document = drafts.create(request, str(uuid.uuid4()), str(uuid.uuid4()), {"fixture": "CTI-secret"}, [])
    # Use the same real encrypted packet bytes under the draft's unique local publication reference.
    sealed = packet()
    store.put(document["publication_id"], 1, sealed.blob, sha256=sealed.ciphertext_sha256, envelopes=TEST_ENVELOPES)
    drafts.advance(document["draft_id"], "failed", expect=("draft",),
                   failure={"code": "INTERNAL", "retryable": False, "at_state": "draft"})
    path = store.packets / document["publication_id"] / "1"
    age(path)
    return store, drafts, document, path


def run(prepared, *, chain=None, ledger=None, **kw):
    return Maintenance(prepared[0], chain or Chain(), ledger or Ledger()).run(now=NOW, **kw)


def tree(root):
    return {p.relative_to(root).as_posix(): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("limits,code", [(StorageLimits(packet_bytes=40), "PAYLOAD_TOO_LARGE"),
                                       (StorageLimits(quota_bytes=40), "STORAGE_QUOTA_EXCEEDED")])
def test_refusal_before_any_packet_write(tmp_path, limits, code):
    store = PacketStore(tmp_path / "data", limits=limits)
    before = tree(store.root)
    with pytest.raises(StorageError) as error:
        put(store, packet())
    assert error.value.code == code
    assert tree(store.root) == before and not list(store.tmp.iterdir())


def test_quota_counts_metadata_staging_and_allows_idempotent_replay(tmp_path):
    store = PacketStore(tmp_path / "data", limits=StorageLimits(quota_count=1))
    sealed = packet()
    put(store, sealed)
    assert put(PacketStore(store.root, limits=StorageLimits(quota_bytes=1)), sealed).blob == sealed.blob
    with pytest.raises(StorageError) as error:
        put(store, packet(2), version=2)
    assert error.value.code == "STORAGE_QUOTA_EXCEEDED"
    used, count = store.usage()
    assert used > len(sealed.blob) and count == 1
    staging = store.tmp / uuid.uuid4().hex
    staging.mkdir()
    (staging / "packet.cti1").write_bytes(bytes(300))
    assert store.usage() == (used + 300, 1)


def test_quota_is_restored_after_delete_and_survives_restart(tmp_path):
    store = PacketStore(tmp_path / "data", limits=StorageLimits(quota_count=1))
    put(store, packet())
    again = PacketStore(store.root, limits=store.limits)
    again.delete(PUB, 1)
    put(again, packet(2), version=2)
    assert again.versions(PUB) == [2]


def _process_put(root, version, blob, digest, gate, queue):
    store = PacketStore(Path(root), limits=StorageLimits(quota_count=1))
    gate.wait(10)
    try:
        store.put(PUB, version, blob, sha256=digest, envelopes=TEST_ENVELOPES)
        queue.put("ok")
    except StorageError as exc:
        queue.put(exc.code)


def test_two_processes_cannot_overbook_quota(tmp_path):
    store = PacketStore(tmp_path / "data")
    context = multiprocessing.get_context("spawn")
    gate, queue = context.Event(), context.Queue()
    processes = []
    for version in (1, 2):
        sealed = packet(version)
        process = context.Process(target=_process_put, args=(str(store.root), version, sealed.blob,
                                                             sealed.ciphertext_sha256, gate, queue))
        process.start()
        processes.append(process)
    gate.set()
    try:
        assert sorted(queue.get(timeout=30) for _ in processes) == ["STORAGE_QUOTA_EXCEEDED", "ok"]
    finally:
        for process in processes:
            process.join(10)
            if process.is_alive():
                process.terminate()
                process.join()
    assert all(process.exitcode == 0 for process in processes)
    assert store.usage()[1] == 1


def test_simulation_reads_only_and_apply_removes_only_eligible(prepared):
    store, drafts, document, path = prepared
    before = tree(store.root)
    result = run(prepared)
    assert len(result["candidates"]) == 1 and result["removed"] == [] and result["diagnostics"] == []
    assert tree(store.root) == before
    applied = run(prepared, apply=True)
    assert applied["removed"] == result["candidates"] and not path.exists()
    assert drafts.get(document["draft_id"])["state"] == "failed"  # never erase task history


@pytest.mark.parametrize("state", ["draft", "prepared", "submitted", "confirmed", "available", "unavailable"])
def test_every_live_or_confirmed_task_is_retained(prepared, state):
    store, drafts, document, path = prepared
    drafts.advance(document["draft_id"], state, expect=("failed",))
    result = run(prepared, apply=True)
    assert not result["candidates"] and path.exists()
    assert result["diagnostics"][0]["reason"] == "task_active"


def test_local_confirmed_packet_retained_even_without_registry(prepared):
    store, drafts, document, path = prepared
    store.confirm(document["publication_id"], 1)
    chain = Chain("CHAIN_UNREACHABLE")
    assert not run(prepared, chain=chain, apply=True)["candidates"]
    assert chain.calls == 0 and path.exists()


@pytest.mark.parametrize("change,reason", [("lease", "task_leased"), ("retry", "task_active"),
                                          ("retryable", "task_active"), ("unknown", "task_unknown"),
                                          ("tx", "transaction_uncertain")])
def test_uncertain_or_active_work_is_retained(prepared, change, reason):
    store, drafts, document, path = prepared
    draft_id = document["draft_id"]
    if change == "lease":
        drafts.acquire(draft_id, "worker", 30, NOW)
    elif change == "retry":
        drafts.schedule_retry(draft_id, NOW + 100)
    elif change == "retryable":
        drafts.advance(draft_id, "failed", expect=("failed",), failure={"retryable": True, "at_state": "draft"})
    elif change == "tx":
        drafts.advance(draft_id, "failed", expect=("failed",), tx={"tx_hash": "0x" + "a" * 64})
    else:
        with drafts._db() as db:
            db.execute("DELETE FROM drafts")
    result = run(prepared, apply=True)
    assert path.exists() and result["diagnostics"][0]["reason"] == reason


@pytest.mark.parametrize("state", ["submitted", "pending", "confirmed", "failed", "down", "reverted"])
def test_transaction_requires_definitive_revert(prepared, state):
    store, drafts, document, path = prepared
    drafts.advance(document["draft_id"], "failed", expect=("failed",), ledger_operation_id=str(uuid.uuid4()))
    result = run(prepared, ledger=Ledger(state), apply=True)
    assert path.exists() == (state != "reverted")
    if state != "reverted":
        assert not result["candidates"]
    assert "TEST-SECRET" not in json.dumps(result)


@pytest.mark.parametrize("code,proof", [("CHAIN_UNREACHABLE", None), (None, {}),
                                      (None, {"status": "withdrawn"}), (None, {"status": "active"})])
def test_registry_unavailable_or_any_proof_blocks_deletion(prepared, code, proof):
    store, drafts, document, path = prepared
    result = run(prepared, chain=Chain(code, proof), apply=True)
    assert not result["candidates"] and path.exists() and result["diagnostics"]


def test_recent_and_invalid_preparations_are_not_eligible(prepared):
    store, drafts, document, path = prepared
    os.utime(path, (NOW, NOW))
    assert not run(prepared, apply=True)["candidates"]
    age(path)
    (path / "packet.cti1").write_bytes(b"tampered-CTI")
    age(path)
    assert not run(prepared, apply=True)["candidates"] and path.exists()


def test_expired_temporary_cleanup_is_bounded_and_does_not_require_registry(prepared):
    store = prepared[0]
    for i in range(3):
        path = store.tmp / uuid.uuid4().hex
        path.mkdir()
        (path / "packet.cti1").write_bytes(b"TEST-ONLY-encrypted-fragment")
        age(path)
    result = run(prepared, chain=Chain("CHAIN_UNREACHABLE"), apply=True, limit=2)
    assert len(result["removed"]) == 2 and result["scan_truncated"]
    assert len(list(store.tmp.iterdir())) == 1
    assert all(item["kind"] == "temporary" for item in result["candidates"])


def test_scan_limit_is_respected(prepared):
    result = run(prepared, scan_limit=1)
    assert result["scan_truncated"] and not result["candidates"]


def test_symlink_never_followed_or_removed(prepared, tmp_path):
    store = prepared[0]
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "secret"
    sentinel.write_bytes(b"secret-outside-store")
    link = store.tmp / uuid.uuid4().hex
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks require OS privileges")
    result = run(prepared, apply=True)
    assert sentinel.read_bytes() == b"secret-outside-store" and link.is_symlink()
    assert not any(item["kind"] == "temporary" for item in result["candidates"])


def test_cli_simulation_does_not_create_keys_or_migrate_database(prepared, monkeypatch, capsys):
    store = prepared[0]
    monkeypatch.setenv("DATA_DIR", str(store.root))
    monkeypatch.delenv("CHAIN_URL", raising=False)
    monkeypatch.setattr(time, "time", lambda: NOW)
    before = tree(store.root)
    assert main([]) == 2  # existing stored preparation cannot be reconciled without the registry
    assert tree(store.root) == before
    output = capsys.readouterr().out
    assert "CTI-secret" not in output and str(store.root) not in output
    assert not (store.root / "caller-sharing.key").exists()


def test_dry_run_of_missing_store_creates_nothing(tmp_path, monkeypatch, capsys):
    root = tmp_path / "not-created"
    monkeypatch.setenv("DATA_DIR", str(root))
    assert main([]) == 2
    assert not root.exists()


@pytest.mark.parametrize("name,value", [("PACKET_MAX_BYTES", "0"), ("PACKET_MAX_BYTES", str(11*1024**2)),
                                       ("PACKET_QUOTA_BYTES", "-1"), ("PACKET_QUOTA_COUNT", "no")])
def test_invalid_configuration_refuses_initialization(tmp_path, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        PacketStore(tmp_path / "not-created")
    assert not (tmp_path / "not-created").exists()


@pytest.mark.parametrize("limits,code", [(StorageLimits(packet_bytes=40), "PAYLOAD_TOO_LARGE"),
                                       (StorageLimits(quota_bytes=40), "STORAGE_QUOTA_EXCEEDED")])
def test_publication_never_available_after_storage_refusal(app, client, gateway, limits, code):
    app.state.packet_store.limits = limits
    draft = new_draft(client, gateway)
    response = publish(client, gateway, draft["draft_id"])
    assert response.status_code == 202
    failed = response.json()
    assert failed["state"] == "failed" and failed["failure"]["code"] == code
    assert not app.state.ledger_fake.submitted
    assert not app.state.packet_store.versions(draft["publication_id"])
    assert not list(app.state.packet_store.tmp.iterdir())


def test_metadata_is_counted_before_first_write(tmp_path):
    sealed = packet()
    store = PacketStore(tmp_path / "data", limits=StorageLimits(quota_bytes=len(sealed.blob)))
    with pytest.raises(StorageError, match="STORAGE_QUOTA_EXCEEDED"):
        put(store, sealed)
    assert not list(store.packets.iterdir()) and not list(store.tmp.iterdir())


def test_startup_recovery_cannot_remove_another_instances_active_write(tmp_path, monkeypatch):
    import app.storage as storage
    first = PacketStore(tmp_path / "data")
    second = PacketStore(first.root)
    writing, proceed, recovered = threading.Event(), threading.Event(), threading.Event()
    real_write = storage._write_file
    errors = []

    def paused_write(path, data):
        if path.name == "packet.cti1":
            writing.set()
            assert proceed.wait(5)
        real_write(path, data)

    def writer():
        try:
            put(first, packet())
        except Exception as exc:
            errors.append(exc)

    def recover():
        try:
            second.recover()
        except Exception as exc:
            errors.append(exc)
        finally:
            recovered.set()

    monkeypatch.setattr(storage, "_write_file", paused_write)
    t1, t2 = threading.Thread(target=writer), threading.Thread(target=recover)
    t1.start()
    assert writing.wait(5)
    t2.start()
    try:
        assert not recovered.wait(0.1)
    finally:
        proceed.set()
        t1.join(10)
        t2.join(10)
    assert not errors and recovered.is_set() and first.get(PUB, 1).state == "stored"


def test_busy_task_database_blocks_risky_cleanup(prepared):
    store, drafts, document, path = prepared
    with drafts._db() as db:
        db.execute("BEGIN IMMEDIATE")
        result = run(prepared, apply=True)
        db.rollback()
    assert path.exists() and not result["candidates"]
    assert result["diagnostics"][0]["reason"] == "reconciliation_uncertain"


def test_inconsistent_task_reference_blocks_deletion(prepared):
    store, drafts, document, path = prepared
    drafts.advance(document["draft_id"], "failed", expect=("failed",), publication_id=PUB)
    result = run(prepared, apply=True)
    assert path.exists() and not result["candidates"]
    assert result["diagnostics"][0]["reason"] == "task_inconsistent"


def test_scan_failure_returns_diagnostic_not_an_unreported_partial_run(prepared, monkeypatch):
    import app.maintenance as maintenance
    original = os.scandir
    def scan(path):
        if Path(path) == prepared[0].packets:
            raise PermissionError("secret-file-system-diagnostic")
        return original(path)
    monkeypatch.setattr(maintenance.os, "scandir", scan)
    result = run(prepared)
    assert result["diagnostics"] == [{"reason": "scan_unavailable"}]
    assert "secret-file" not in json.dumps(result)


def test_limit_also_bounds_uncertain_reconciliation_attempts(prepared):
    store, drafts, document, path = prepared
    for version in (2, 3):
        sealed = packet(version)
        store.put(document["publication_id"], version, sealed.blob, sha256=sealed.ciphertext_sha256,
                  envelopes=TEST_ENVELOPES)
        age(path.parent / str(version))
    result = run(prepared, chain=Chain("CHAIN_UNREACHABLE"), apply=True, limit=2)
    assert result["checked_preparations"] == 2 and result["scan_truncated"]
    assert not result["candidates"] and store.versions(document["publication_id"]) == [1, 2, 3]
