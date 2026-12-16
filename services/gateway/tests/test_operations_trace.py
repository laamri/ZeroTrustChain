import uuid
from tests.test_relay_roles import relay, seen


def test_gateway_generates_trace_and_forwards_it_without_trusting_browser(relay, seen):
    relay.login("analyste-a")
    forged = str(uuid.uuid4())
    response = relay.client.get("/api/v1/sharing/catalog", headers={"X-Trace-Id": forged})
    assert response.status_code == 200
    trace = response.headers["X-Trace-Id"]
    assert trace != forged and seen[-1]["headers"]["x-trace-id"] == trace


def test_each_browser_request_gets_its_own_trace(relay):
    relay.login("lecteur-a")
    first = relay.client.get("/api/v1/sharing/catalog")
    second = relay.client.get("/api/v1/sharing/catalog")
    assert first.headers["X-Trace-Id"] != second.headers["X-Trace-Id"]
