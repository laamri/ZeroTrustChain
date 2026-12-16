import io
import json
import logging
import sqlite3
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from ztc_auth import Principal, install_authz
from ztc_auth.observability import CURRENT, Telemetry, install_observability, log, register_operator, trace_headers

ORG = "0x" + "a1" * 32
TRACE = str(uuid.uuid4())
REF = str(uuid.uuid4())


def application(tmp_path, *, trusted=True, probe=None):
    app = FastAPI()
    install_authz(app, modes={"cti": "authorize"}, authenticator=lambda headers, cookies: Principal(
        REF, ORG, headers.get("x-test-role", "org_admin")))
    telemetry = install_observability(app, data_dir=tmp_path, service="cti", organization="org-a", trust_header=trusted)
    register_operator(app, telemetry, prefix="/api/v1/cti", probe=probe or (lambda: ({"misp": "up"}, {}, None)))
    return app, telemetry


@pytest.mark.parametrize("trusted", [True, False])
def test_trace_header_and_legacy_correlation_are_separate(tmp_path, trusted):
    app, telemetry = application(tmp_path, trusted=trusted)
    with TestClient(app) as client:
        response = client.get("/api/v1/cti/operations/status", headers={"X-Trace-Id": TRACE})
    assert response.status_code == 200, response.text
    assert (response.headers["x-trace-id"] == TRACE) == trusted
    assert response.headers["cache-control"] == "no-store"
    assert telemetry.snapshot()["metrics"]["requests"] == 1
    assert CURRENT.get() is None


def test_refusals_are_traced_without_query_headers_or_input(tmp_path):
    app, telemetry = application(tmp_path)
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    log.addHandler(handler)
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/cti/operations/status?password=SECRET_PASSWORD", headers={
                "x-test-role": "reader", "Authorization": "SECRET_TOKEN", "X-Trace-Id": "SECRET_KEY\tbad"})
            assert response.status_code == 403
            assert client.get("/SECRET_PLAINTEXT?key=SECRET_KEY").status_code == 404
        entries = [json.loads(line) for line in stream.getvalue().splitlines()]
        assert len(entries) == 2
        assert entries[0]["operation"] == "getCtiOperations" and entries[1]["operation"] == "unmatched"
        assert entries[0]["status"] == 403
        assert "SECRET_" not in stream.getvalue()
        assert telemetry.snapshot()["metrics"]["errors"] == 2
    finally:
        log.removeHandler(handler)


def test_durable_task_binding_and_parent_link_survive_restart(tmp_path):
    first = Telemetry(tmp_path, "sharing", "org-a")
    token = CURRENT.set(TRACE)
    try:
        assert first.bind("draft", REF) == TRACE
    finally:
        CURRENT.reset(token)
    second = Telemetry(tmp_path, "sharing", "org-a")
    another = str(uuid.uuid4())
    token = CURRENT.set(another)
    try:
        with second.flow("draft", REF):
            assert trace_headers() == {"X-Trace-Id": TRACE}
            second.emit("transaction_observed", kind="transaction", reference="0x" + "ab" * 32)
        assert CURRENT.get() == another
    finally:
        CURRENT.reset(token)
    events = second.snapshot(TRACE)["events"]
    assert {e["event"] for e in events} >= {"task_followed", "task_linked", "transaction_observed"}
    assert all(e["trace_id"] == TRACE for e in events)
    assert any(e.get("reference") == TRACE and e["event"] == "task_linked" for e in second.snapshot(another)["events"])


def test_field_allowlist_and_event_retention(tmp_path):
    telemetry = Telemetry(tmp_path, "sharing", "org-a")
    telemetry.MAX_EVENTS = 3
    token = CURRENT.set(TRACE)
    try:
        for _ in range(5):
            telemetry.emit("task_followed", kind="import", reference=REF, password="SECRET_PASSWORD",
                           token="SECRET_TOKEN", content="SECRET_CTI", exception="SECRET_KEY")
        telemetry.emit("safe_event", kind="publication", reference="SECRET_CTI", state="SECRET_PASSWORD")
    finally:
        CURRENT.reset(token)
    events = telemetry.snapshot()["events"]
    assert len(events) == 3 and "SECRET_" not in json.dumps(events)
    assert "reference" not in events[0]


def test_probe_failure_is_degraded_not_healthy(tmp_path):
    def broken():
        raise ConnectionError("SECRET_PASSWORD https://credential@private/")
    app, _ = application(tmp_path, probe=broken)
    with TestClient(app) as client:
        response = client.get("/api/v1/cti/operations/status")
    body = response.json()
    assert body["process"] == "up" and body["status"] == "degraded"
    assert body["dependencies"] == {"dependencies": "down"}
    assert "SECRET_" not in response.text


def test_diagnostic_store_failure_is_visible_and_does_not_break_request(tmp_path, monkeypatch):
    app, telemetry = application(tmp_path)
    def broken():
        raise sqlite3.OperationalError("SECRET_KEY")
    monkeypatch.setattr(telemetry, "db", broken)
    with TestClient(app) as client:
        response = client.get("/api/v1/cti/operations/status")
    assert response.status_code == 200 and response.json()["diagnostics_degraded"]
    assert response.json()["status"] == "degraded" and "SECRET_KEY" not in response.text


def test_trace_query_and_role_are_validated(tmp_path):
    app, _ = application(tmp_path)
    with TestClient(app) as client:
        assert client.get("/api/v1/cti/operations/traces/invalid").status_code == 422
        assert client.get(f"/api/v1/cti/operations/traces/{TRACE}", headers={"x-test-role": "contributor"}).status_code == 403
        assert client.get(f"/api/v1/cti/operations/traces/{TRACE}").status_code == 200
