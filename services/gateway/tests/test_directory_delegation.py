"""Only the authenticated org_admin session can create the separate admin delegation."""
from dataclasses import replace

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
import pytest
from ztc_auth import PublicKeyFile, ServiceTokenAuthenticator

from conftest import Org, make_settings
from test_relay_roles import Router

PATH = "/api/v1/sharing/directory/encryption-key"


@pytest.fixture
def lab(tmp_path):
    seen = []
    backend = FastAPI()

    @backend.api_route(PATH, methods=["GET", "POST"])
    def record(request: Request):
        seen.append(dict(request.headers))
        return {"ok": True}

    settings = make_settings(tmp_path, public_key_dir=tmp_path / "pub", upstreams={"sharing": "http://sharing:8002"})
    from app.main import create_app
    org = Org.__new__(Org)
    org.settings, org.passwords = settings, {}
    org.app = create_app(settings, upstream_transport=Router({"sharing": backend}))
    org.client = TestClient(org.app, base_url="https://org-a.localhost")
    for role in ("org_admin", "reader", "contributor"):
        org.add_user(role, role)
    with org.client:
        yield org, seen


def test_two_audiences_are_server_issued_and_spoofed_headers_are_removed(lab):
    org, seen = lab
    org.login("org_admin")
    response = org.client.post(PATH, json={"operation_id": "public-operation"},
        headers={"X-ZTC-Admin-Delegation": "Bearer attacker", "Authorization": "Bearer attacker",
                 "CTI-Share-Signature": "attacker", "X-Org-Id": "attacker"})
    assert response.status_code == 200
    (headers,) = seen
    key = PublicKeyFile(org.settings.public_key_dir / "service-token-ed25519.pub")
    local = ServiceTokenAuthenticator(key, service="sharing", org_slug="org-a", org_id=org.settings.org_id)(headers, {})
    delegated = ServiceTokenAuthenticator(key, service="admin", org_slug="org-a", org_id=org.settings.org_id)(
        {"authorization": headers["x-ztc-admin-delegation"]}, {})
    assert local == delegated and local.role == "org_admin"
    assert headers["authorization"] != headers["x-ztc-admin-delegation"]
    assert "cti-share-signature" not in headers and "x-org-id" not in headers and "cookie" not in headers
    assert headers["x-ztc-admin-delegation"] not in response.text
    org.client.get(PATH, headers={"X-ZTC-Admin-Delegation": "Bearer attacker"})
    assert "x-ztc-admin-delegation" not in seen[-1]


@pytest.mark.parametrize("role", [None, "reader", "contributor"])
def test_no_delegation_for_anonymous_or_other_roles(lab, role):
    org, seen = lab
    if role:
        org.login(role)
    assert org.client.post(PATH, json={}).status_code == (403 if role else 401)
    assert seen == []
