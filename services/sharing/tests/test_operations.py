import uuid
import threading
import httpx
import pytest
from ztc_auth.observability import CURRENT, trace_headers
from tests.test_publications import app, client, gateway, new_draft, publish, headers
from app.publications import HttpLedger
from app.cti_client import CtiClient
from app.exchange import ChainReader

TRACE = "12345678-1234-4234-8234-123456789abc"
PATH = "/api/v1/sharing/operations/status"


def test_publication_keeps_the_draft_trace_through_worker_and_transaction(app, client, gateway, monkeypatch):
    seen = []
    original = app.state.cti.filtered_event
    def filtered(body):
        seen.append(("cti", trace_headers()))
        return original(body)
    monkeypatch.setattr(app.state.cti, "filtered_event", filtered)
    client.headers["X-Trace-Id"] = TRACE
    draft = new_draft(client, gateway)
    ledger = app.state.ledger_fake
    submitted = ledger.on_submit
    def submit(operation, body):
        seen.append(("ledger", trace_headers()))
        return submitted(operation, body)
    ledger.on_submit = submit
    client.headers["X-Trace-Id"] = str(uuid.uuid4())
    result = publish(client, gateway, draft["draft_id"])
    assert result.json()["state"] == "available", result.text
    assert seen == [("cti", {"X-Trace-Id": TRACE}), ("ledger", {"X-Trace-Id": TRACE})]
    events = app.state.telemetry.snapshot(TRACE)["events"]
    assert any(event.get("kind") == "operation" for event in events)
    assert any(event.get("reference") == draft["publication_id"] for event in events)


def test_real_internal_clients_propagate_the_same_trace_without_body_logging(tmp_path):
    observed = []
    class Issuer:
        def issue(self, service): return "TEST-ONLY-BEARER"
    def endpoint(request):
        observed.append((request.url.path, request.headers.get("X-Trace-Id")))
        return httpx.Response(200, json={"state": "pending", "status": "active"})
    transport = httpx.MockTransport(endpoint)
    ledger, cti, chain = HttpLedger("http://ledger", Issuer(), transport=transport), CtiClient("http://cti", Issuer(), transport=transport), ChainReader("http://ledger", Issuer(), transport=transport)
    token = CURRENT.set(TRACE)
    try:
        ledger.submit(str(uuid.uuid4()), {"TEST-ONLY": "BODY-SENTINEL"})
        cti._post("/internal/cti/misp-imports", {}, "unavailable")
        chain.status("0x" + "a1" * 32)
    finally:
        CURRENT.reset(token)
    assert len(observed) == 3 and all(trace == TRACE for _, trace in observed)


def test_background_submission_links_the_browser_trace_to_the_original_task(app, client, gateway, monkeypatch):
    client.headers["X-Trace-Id"] = TRACE
    draft = new_draft(client, gateway)
    incoming = str(uuid.uuid4())
    client.headers["X-Trace-Id"] = incoming
    done = threading.Event()
    original = app.state.publisher._drop
    def dropped(draft_id):
        try:
            original(draft_id)
        finally:
            done.set()
    monkeypatch.setattr(app.state.publisher, "_drop", dropped)
    app.state.publisher.background = True
    response = publish(client, gateway, draft["draft_id"])
    assert response.status_code == 202 and done.wait(10)
    events = app.state.telemetry.snapshot(incoming)["events"]
    assert any(event.get("kind") == "related_trace" and event.get("reference") == TRACE for event in events)


@pytest.mark.parametrize("role", ["reader", "contributor", "coordinator"])
def test_operator_endpoints_are_protected(client, gateway, role):
    for path in [PATH, f"/api/v1/sharing/operations/traces/{TRACE}"]:
        assert client.get(path, headers=headers(gateway, role)).status_code == 403
        assert client.get(path).status_code == 401


def test_admin_sees_task_states_not_plaintext(app, client, gateway):
    new_draft(client, gateway)
    response = client.get(PATH, headers=headers(gateway, "org_admin"))
    assert response.status_code == 200, response.text
    assert response.json()["tasks"]["publications"] == {"draft": 1}
    assert "Campagne de phishing" not in response.text and "login-portal.example.com" not in response.text
    from app import schemas
    assert not schemas.errors("operations.schema.json", response.json())
