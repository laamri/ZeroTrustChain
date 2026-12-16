import uuid
import httpx
from ztc_auth.observability import trace_headers
from tests.test_receptions import app, client, offer, start, TX
from tests.test_imports import FakeCti

TRACE = "12345678-1234-4234-8234-123456789abc"


def test_reception_exchange_and_misp_import_share_a_trace_and_reference_the_proof(app, client):
    offer(app)
    seen = []
    producer = app.state.producer
    def serve(request):
        seen.append(("exchange", request.headers.get("X-Trace-Id")))
        return producer(request)
    app.state.receiver.client.transport = httpx.MockTransport(serve)
    cti = FakeCti()
    original = cti.write_import
    def write(body):
        seen.append(("cti", trace_headers().get("X-Trace-Id")))
        return original(body)
    cti.write_import = write
    app.state.cti = cti
    client.headers["X-Trace-Id"] = TRACE
    result = start(app, client, auto_import=True)
    assert result.status_code in (200, 201, 202), result.text
    assert result.json()["state"] == "imported", result.text
    assert [source for source, _ in seen] == ["exchange", "exchange", "cti"]
    assert all(trace == TRACE for _, trace in seen)
    events = app.state.telemetry.snapshot(TRACE)["events"]
    assert any(event.get("reference") == TX and event.get("kind") == "transaction" for event in events)
