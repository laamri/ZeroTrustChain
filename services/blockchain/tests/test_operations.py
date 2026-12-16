import pytest
from tests.test_reads import api
from tests.test_ledger import keys, make_ledger, op, register, ADMIN, secrets_of
from ztc_auth.observability import CURRENT, Telemetry

PATH = "/api/v1/chain/operations/status"


def test_fresh_rpc_probe_detects_stopped_besu_even_with_cached_manifest(api, monkeypatch):
    client, gw, chain, app = api
    chain.block_number = 45
    response = client.get(PATH, headers=gw.headers("org_admin", "blockchain"))
    assert response.status_code == 200, response.text
    assert response.json()["dependencies"]["besu"] == "up"
    def stopped():
        raise ConnectionError("SECRET_RPC_CREDENTIAL")
    monkeypatch.setattr(app.state.ledger, "_require_chain_id", stopped)
    response = client.get(PATH, headers=gw.headers("org_admin", "blockchain"))
    assert response.json()["dependencies"]["besu"] == "down" and response.json()["status"] == "degraded"
    assert "SECRET_RPC_CREDENTIAL" not in response.text


def test_index_lag_is_measured_after_finality_and_down_is_not_zero(api):
    client, gw, chain, app = api
    chain.block_number = 45
    class Index:
        confirmations = 2
        def status(self): return {"checkpoint": 40, "pending_notifications": 3, "degraded": False}
    app.state.indexer = Index()
    body = client.get(PATH, headers=gw.headers("org_admin", "blockchain")).json()
    assert body["index"]["lag_blocks"] == 3 and body["index"]["degraded"]
    app.state.ledger = None
    body = client.get(PATH, headers=gw.headers("org_admin", "blockchain")).json()
    assert body["index"]["lag_blocks"] is None and body["index"]["degraded"]


@pytest.mark.parametrize("role", ["reader", "contributor"])
def test_operator_route_refuses_ordinary_accounts(api, role):
    client, gw, _, _ = api
    assert client.get(PATH, headers=gw.headers(role, "blockchain")).status_code == 403


def test_transaction_submission_and_background_receipt_keep_the_trace_after_reload(tmp_path, keys):
    trace = "12345678-1234-4234-8234-123456789abc"
    ledger, chain = make_ledger(tmp_path, keys)
    ledger.telemetry = Telemetry(tmp_path / "observability", "blockchain", "org-a")
    token = CURRENT.set(trace)
    try:
        task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    finally:
        CURRENT.reset(token)
    chain.mine(task.tx_hash, status=1)
    ledger.telemetry = Telemetry(tmp_path / "observability", "blockchain", "org-a")
    ledger.poll_once()
    events = ledger.telemetry.snapshot(trace)["events"]
    assert any(event.get("kind") == "transaction" and event.get("reference") == task.tx_hash
               and event.get("state") == "confirmed" for event in events)
    import json
    assert all(secret not in json.dumps(events) for secret in secrets_of(keys))
