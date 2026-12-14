"""US-059: real sessions, service tokens and role middleware; synthetic upstream data."""
import json
import secrets
import sqlite3
import time
import uuid
from dataclasses import replace

import httpx
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from ztc_auth import Principal, PublicKeyFile, ServiceTokenAuthenticator, current_principal, install_authz

from app.audit import AuditStore, response_metadata
from app.main import create_app
from app.sessions import COOKIE_NAME
from conftest import ORG_A_ID, ORG_B_ID, Org, make_settings

AUDIT = "/api/v1/auth/audit"
DRAFT = str(uuid.uuid4())
PUB, TX = "0x" + "ab" * 32, "0x" + "cd" * 32
PUBLISH = f"/api/v1/sharing/drafts/{DRAFT}/publish"
WITHDRAW = f"/api/v1/sharing/publications/{PUB}/versions/1/withdraw"


@pytest.fixture
def gateway(tmp_path):
    settings = replace(make_settings(tmp_path / "a"), public_key_dir=tmp_path / "pub",
                       upstreams={"sharing": "http://sharing-a"})
    upstream = FastAPI()
    auth = ServiceTokenAuthenticator(PublicKeyFile(settings.public_key_dir / "service-token-ed25519.pub"),
                                     service="sharing", org_slug="org-a", org_id=ORG_A_ID)
    install_authz(upstream, modes={"sharing": "authorize"}, authenticator=auth)
    seen = []
    reply = {"status": 200, "data": {"state": "confirmed", "publication_id": PUB, "version": 1,
                                     "tx": {"tx_hash": TX}}}

    def mutation(request: Request, p: Principal = Depends(current_principal)):
        seen.append({"principal": p, "correlation_id": request.headers.get("x-correlation-id")})
        return JSONResponse(reply["data"], status_code=reply["status"])

    upstream.post("/api/v1/sharing/drafts/{draft_id}/publish")(mutation)
    upstream.post("/api/v1/sharing/publications/{publication_id}/versions/{version}/withdraw")(mutation)
    o = Org.__new__(Org)
    o.settings, o.passwords = settings, {}
    o.app = create_app(settings, upstream_transport=httpx.ASGITransport(app=upstream))
    o.client = TestClient(o.app, base_url="https://org-a.localhost")
    o.seen, o.reply = seen, reply
    for name, role in (("admin-a", "org_admin"), ("alice-a", "contributor"),
                        ("bob-a", "contributor"), ("reader-a", "reader")):
        o.add_user(name, role)
    with o.client:
        yield o


def entries(gateway, **filters):
    gateway.login("admin-a")
    response = gateway.client.get(AUDIT, params=filters)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()


def test_two_users_publication_and_withdrawal_are_attributable_and_persistent(gateway):
    gateway.login("alice-a")
    published = gateway.client.post(PUBLISH)
    gateway.login("bob-a")
    withdrawn = gateway.client.post(WITHDRAW)
    rows = entries(gateway)["items"]
    assert len(rows) == 2
    for row, username, action, response in zip(rows, ("bob-a", "alice-a"),
                                               ("withdrawPublication", "publishDraft"), (withdrawn, published)):
        assert row["user_id"] == gateway.store.get_user_by_username(username).user_id
        assert row["org_id"] == ORG_A_ID and row["role"] == "contributor"
        assert row["action"] == action and row["outcome"] == "succeeded" and row["http_status"] == 200
        assert row["metadata"]["publication_id"] == PUB and row["metadata"]["tx_hash"] == TX
        assert row["metadata"]["service_state"] == "confirmed"
        assert row["correlation_id"] == response.headers["x-audit-correlation-id"]
        uuid.UUID(row["correlation_id"])
    assert rows[1]["metadata"]["reference_id"] == DRAFT
    assert gateway.seen[0]["correlation_id"] == rows[1]["correlation_id"]
    reopened = AuditStore(gateway.settings.data_dir / "audit.sqlite3")
    assert reopened.page(ORG_A_ID)["items"] == rows


@pytest.mark.parametrize("user", ["alice-a", "reader-a"])
def test_non_admin_cannot_read_audit(gateway, user):
    gateway.login(user)
    assert gateway.client.get(AUDIT).status_code == 403


def test_tenant_isolation_and_query_spoofing(gateway, tmp_path):
    gateway.login("alice-a")
    gateway.client.post(PUBLISH)
    assert len(entries(gateway)["items"]) == 1
    assert gateway.client.get(AUDIT, params={"org_id": ORG_B_ID}).status_code == 422
    other = Org(make_settings(tmp_path / "b", org_slug="org-b", org_id=ORG_B_ID))
    other.add_user("admin-b", "org_admin")
    with other.client:
        other.client.cookies.set(COOKIE_NAME, gateway.client.cookies.get(COOKIE_NAME))
        assert other.client.get(AUDIT).status_code == 401
        other.client.cookies.clear()
        other.login("admin-b")
        assert other.client.get(AUDIT).json()["items"] == []
    assert gateway.app.state.audit.page(ORG_B_ID)["items"] == []


def test_refused_mutation_is_sanitized_and_identity_is_not_spoofable(gateway, caplog):
    gateway.login("reader-a")
    secret = secrets.token_urlsafe(40)
    gateway.reply["data"]["private_detail"] = secret
    response = gateway.client.post(PUBLISH + "?secret=" + secret, json={"password": secret, "cti": secret},
                                   headers={"Authorization": "Bearer " + secret, "X-User-Id": secret,
                                            "X-Correlation-Id": secret, "X-Org-Id": ORG_B_ID})
    assert response.status_code == 403 and gateway.seen == []
    row = entries(gateway)["items"][0]
    assert row["outcome"] == "denied" and row["metadata"]["error_code"] == "ROLE_FORBIDDEN"
    assert row["user_id"] == gateway.store.get_user_by_username("reader-a").user_id
    assert row["org_id"] == ORG_A_ID and row["correlation_id"] != secret
    assert secret not in json.dumps(row) and secret not in caplog.text
    assert secret.encode() not in (gateway.settings.data_dir / "audit.sqlite3").read_bytes()


@pytest.mark.parametrize("status,state,outcome", [(202, "submitted", "accepted"), (200, "failed", "succeeded"),
                                                   (502, "reverted", "failed")])
def test_http_outcome_and_chain_state_are_distinct(gateway, status, state, outcome):
    gateway.reply.update(status=status, data={"state": state, "tx_hash": TX})
    gateway.login("alice-a")
    gateway.client.post(PUBLISH)
    row = entries(gateway)["items"][0]
    assert row["outcome"] == outcome and row["metadata"]["service_state"] == state


def test_response_secrets_and_untyped_references_are_never_persisted(gateway):
    secret = secrets.token_urlsafe(32)
    gateway.reply["data"] = {"state": {"secret": secret}, "publication_id": secret, "tx": {"tx_hash": secret},
                             "reason": secret, "justification": secret, "password": secret, "token": secret}
    gateway.login("alice-a")
    assert gateway.client.post(PUBLISH).status_code == 200
    assert secret not in json.dumps(entries(gateway))
    assert secret.encode() not in (gateway.settings.data_dir / "audit.sqlite3").read_bytes()
    assert response_metadata(b'[]') == {} and response_metadata(b'not json') == {}
    assert response_metadata(b'[' * 1200 + b']' * 1200) == {}


def test_large_response_is_forwarded_without_persisting_its_body(gateway):
    gateway.reply["data"] = {"content": "synthetic-cti-" * 10000, "publication_id": PUB}
    gateway.login("alice-a")
    response = gateway.client.post(PUBLISH)
    assert response.status_code == 200 and len(response.content) > 65536
    row = entries(gateway)["items"][0]
    assert row["metadata"] == {"reference_type": "draft_id", "reference_id": DRAFT}
    assert b"synthetic-cti-" not in (gateway.settings.data_dir / "audit.sqlite3").read_bytes()


def test_pagination_and_filters_are_stable_when_new_entries_arrive(gateway):
    gateway.login("alice-a")
    for _ in range(3):
        gateway.client.post(PUBLISH)
    first = entries(gateway, limit=2, action="publishDraft")
    gateway.client.post(WITHDRAW)
    second = entries(gateway, limit=2, action="publishDraft", before=first["next_before"])
    assert len(first["items"]) == 2 and len(second["items"]) == 1 and second["next_before"] is None
    assert not set(x["event_id"] for x in first["items"]) & set(x["event_id"] for x in second["items"])
    assert entries(gateway, outcome="denied")["items"] == []
    assert entries(gateway, user_id=gateway.store.get_user_by_username("alice-a").user_id)["items"]
    for params in ({"limit": 101}, {"before": -1}, {"before": 2**64}, {"user_id": "invalid"}, {"action": "a' OR 1=1"}):
        assert gateway.client.get(AUDIT, params=params).status_code == 422


def test_gateway_role_refusal_is_also_audited(gateway):
    gateway.login("reader-a")
    assert gateway.client.post("/api/v1/auth/users", json={"username": "never-saved"}).status_code == 403
    row = entries(gateway)["items"][0]
    assert row["action"] == "createUser" and row["outcome"] == "denied"


def test_no_verified_identity_means_no_attribution(gateway):
    assert gateway.client.post(PUBLISH).status_code == 401
    assert entries(gateway)["items"] == []


def test_audit_intent_failure_blocks_mutation(gateway, monkeypatch):
    def unavailable(*args):
        raise sqlite3.OperationalError("synthetic unavailable")
    monkeypatch.setattr(gateway.app.state.audit, "begin", unavailable)
    gateway.login("alice-a")
    assert gateway.client.post(PUBLISH).status_code == 500 and gateway.seen == []


def test_result_write_failure_keeps_unknown_intent_without_replaying(gateway, monkeypatch):
    def unavailable(*args):
        raise sqlite3.OperationalError("synthetic unavailable")
    monkeypatch.setattr(gateway.app.state.audit, "finish", unavailable)
    gateway.login("alice-a")
    assert gateway.client.post(PUBLISH).status_code == 200 and len(gateway.seen) == 1
    row = entries(gateway)["items"][0]
    assert row["outcome"] == "started" and row["http_status"] is None


def test_retention_and_event_cap(tmp_path):
    from ztc_auth import Principal
    store = AuditStore(tmp_path / "audit.sqlite3", retention_days=1, max_events=3)
    principal = Principal(user_id=str(uuid.uuid4()), org_id=ORG_A_ID, role="contributor")
    for _ in range(5):
        store.begin(principal, "publishDraft", str(uuid.uuid4()), {})
    assert len(store.page(ORG_A_ID)["items"]) == 3
    store.db.execute("UPDATE audit SET at = ?", (int(time.time()) - 86401,))
    assert store.page(ORG_A_ID)["items"] == []
