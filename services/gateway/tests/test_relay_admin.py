"""US-014 : relais /api/v1/admin de la passerelle du coordinateur vers le service admin.

Le service admin est remplacé par une application qui enregistre ce qu'elle reçoit : ces tests
vérifient ce que la passerelle transmet ; les règles métier sont testées dans services/admin.
"""
from __future__ import annotations

import uuid
from dataclasses import replace

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from ztc_auth import PublicKeyFile, ServiceTokenAuthenticator

from app.sessions import COOKIE_NAME
from conftest import Org, make_settings
from test_relay_roles import Router

ORG_D_ID = "0xbf8f2d3c77e3cb774a19e710c9ac650997b2185a55bf65280659098d451d7f48"
ADMIN = "https://admin-org-d:8444"
BASE = "/api/v1/admin/membership-requests"
REQUEST_ID = str(uuid.uuid4())


def recording_admin(seen: list) -> FastAPI:
    app = FastAPI()

    async def record(request: Request) -> dict:
        seen.append({"path": request.url.path, "headers": dict(request.headers), "body": await request.body()})
        return {"ok": True}

    for method, path in (("POST", BASE), ("GET", BASE), ("GET", BASE + "/{request_id}"),
                         ("PATCH", BASE + "/{request_id}"), ("GET", BASE + "/{request_id}/status"),
                         ("POST", BASE + "/{request_id}/account-challenge"),
                         ("POST", BASE + "/{request_id}/account-proof")):
        app.add_api_route(path, record, methods=[method])
    return app


class CoordinatorOrg(Org):
    def __init__(self, data_dir, seen, *, admin=True):
        settings = make_settings(data_dir, org_slug="org-d", org_id=ORG_D_ID, org_kind="governance",
                                 org_name="Coordinateur")
        settings = replace(settings, public_key_dir=data_dir / "pub",
                           upstreams={"admin": ADMIN} if admin else {})
        from app.main import create_app
        self.settings = settings
        self.app = create_app(settings, upstream_transport=Router({"admin-org-d": recording_admin(seen)}))
        self.client = TestClient(self.app, base_url="https://org-d.localhost")
        self.passwords = {}


@pytest.fixture
def seen():
    return []


@pytest.fixture
def coordinator(tmp_path, seen):
    org = CoordinatorOrg(tmp_path / "org-d", seen)
    org.add_user("coordinateur", "coordinator")
    with org.client:
        yield org


def test_anonymous_submission_is_relayed_without_any_credential(coordinator, seen):
    response = coordinator.client.post(BASE, json={"legal_name": "X"},
                                       headers={"Authorization": "Bearer usurpation", "X-Org-Id": ORG_D_ID},
                                       cookies={COOKIE_NAME: "faux"})
    assert response.status_code == 200, response.text
    (call,) = seen
    assert call["path"] == BASE and call["body"] == b'{"legal_name":"X"}'
    assert "authorization" not in call["headers"]
    assert "cookie" not in call["headers"] and "x-org-id" not in call["headers"]


def test_tracking_read_forwards_only_the_client_bearer(coordinator, seen):
    token = "t" * 43
    response = coordinator.client.get(f"{BASE}/{REQUEST_ID}/status", headers={"Authorization": f"Bearer {token}"},
                                      cookies={COOKIE_NAME: "faux"})
    assert response.status_code == 200, response.text
    assert seen[0]["headers"]["authorization"] == f"Bearer {token}"
    assert "cookie" not in seen[0]["headers"]


@pytest.mark.parametrize("suffix", ["/account-challenge", "/account-proof"])
def test_account_proof_routes_forward_only_the_client_bearer(coordinator, seen, suffix):
    token = "p" * 43
    response = coordinator.client.post(f"{BASE}/{REQUEST_ID}{suffix}", json={"nonce": "n"},
                                       headers={"Authorization": f"Bearer {token}"}, cookies={COOKIE_NAME: "faux"})
    assert response.status_code == 200, response.text
    assert seen[0]["headers"]["authorization"] == f"Bearer {token}"
    assert "cookie" not in seen[0]["headers"]


def test_decision_requires_a_session_and_forwards_the_idempotency_key(coordinator, seen):
    key = str(uuid.uuid4())
    body = {"decision": "reject", "reason": "Dossier incomplet."}
    assert coordinator.client.patch(f"{BASE}/{REQUEST_ID}", json=body,
                                    headers={"Authorization": "Bearer " + "p" * 43}).status_code == 401
    assert seen == []
    assert coordinator.login("coordinateur").status_code == 204
    response = coordinator.client.patch(f"{BASE}/{REQUEST_ID}", json=body, headers={"Idempotency-Key": key})
    assert response.status_code == 200, response.text
    assert seen[0]["headers"]["idempotency-key"] == key
    token = seen[0]["headers"]["authorization"].removeprefix("Bearer ")
    key_file = PublicKeyFile(coordinator.settings.public_key_dir / "service-token-ed25519.pub")
    principal = ServiceTokenAuthenticator(key_file, service="admin", org_slug="org-d", org_id=ORG_D_ID)(
        {"authorization": f"Bearer {token}"}, {})
    assert principal.role == "coordinator"


def test_coordinator_routes_require_a_session_and_carry_a_service_token(coordinator, seen):
    assert coordinator.client.get(BASE).status_code == 401
    assert coordinator.client.get(f"{BASE}/{REQUEST_ID}").status_code == 401
    assert seen == []

    assert coordinator.login("coordinateur").status_code == 204
    assert coordinator.client.get(BASE, headers={"Authorization": "Bearer usurpation"}).status_code == 200
    token = seen[0]["headers"]["authorization"].removeprefix("Bearer ")
    assert token != "usurpation"
    key = PublicKeyFile(coordinator.settings.public_key_dir / "service-token-ed25519.pub")
    principal = ServiceTokenAuthenticator(key, service="admin", org_slug="org-d", org_id=ORG_D_ID)(
        {"authorization": f"Bearer {token}"}, {})
    assert principal.role == "coordinator" and principal.org_id == ORG_D_ID


def test_directory_routes_are_not_relayed(coordinator, seen):
    assert coordinator.login("coordinateur").status_code == 204
    assert coordinator.client.get("/api/v1/directory/organizations").status_code in (401, 404)
    assert seen == []


def test_gateway_without_admin_upstream_does_not_serve_admin_routes(tmp_path, seen):
    org = CoordinatorOrg(tmp_path / "org-d", seen, admin=False)
    with org.client:
        assert org.client.post(BASE, json={}).status_code == 404
        assert org.client.get(f"{BASE}/{REQUEST_ID}/status", headers={"Authorization": "Bearer x"}).status_code == 404
    assert seen == []
