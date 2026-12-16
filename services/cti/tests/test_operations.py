import json
import pytest
from ztc_auth.testing import FakeGateway
from test_misp import client, gateway, configure, FakePyMISP, API_KEY, ORG_B
from app import misp

PATH = "/api/v1/cti/operations/status"


@pytest.mark.parametrize("outcome,expected", [("ok", "up"), ("unavailable", "down"), ("auth", "down")])
def test_misp_is_probed_fresh_and_failures_are_not_healthy(client, gateway, monkeypatch, outcome, expected):
    assert configure(client, gateway).status_code == 200
    monkeypatch.setattr(misp, "PyMISP", FakePyMISP)
    monkeypatch.setattr(FakePyMISP, "outcome", outcome)
    response = client.get(PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["dependencies"]["misp"] == expected
    assert body["status"] == ("up" if expected == "up" else "degraded")
    assert API_KEY not in response.text and "misp-a.example.test" not in response.text
    assert response.headers["cache-control"] == "no-store"
    if outcome == "ok":
        monkeypatch.setattr(FakePyMISP, "outcome", "unavailable")
        assert client.get(PATH, headers=gateway.headers("org_admin", "cti")).json()["dependencies"]["misp"] == "down"


def test_unconfigured_is_explicit(client, gateway):
    body = client.get(PATH, headers=gateway.headers("org_admin", "cti")).json()
    assert body["dependencies"]["misp"] == "unconfigured" and body["status"] == "degraded"


def test_other_tenant_cannot_read_even_with_a_valid_gateway_signature(client, gateway):
    assert client.get(PATH, headers=gateway.headers("org_admin", "cti", org_id=ORG_B)).status_code == 403


@pytest.mark.parametrize("role", ["reader", "contributor", "coordinator"])
def test_unprivileged_diagnostics_and_traces_refused(client, gateway, role):
    for path in [PATH, "/api/v1/cti/operations/traces/12345678-1234-4234-8234-123456789abc"]:
        assert client.get(path, headers=gateway.headers(role, "cti")).status_code == 403
        assert client.get(path).status_code == 401
