"""Provisioned public material, separate delegations, canonical signing, bounded replies and retries."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import ssl
import uuid

import httpx
import certifi
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from fastapi.testclient import TestClient
from ctishare_crypto import public_key_fingerprint, verify_request
from ztc_auth import PublicKeyFile, ServiceTokenAuthenticator
from ztc_auth.testing import FakeGateway

from app.directory import BASE, DELEGATION
from app.main import create_app

ORG = "0x" + "ab" * 32
COORDINATOR = "0x" + "dd" * 32
PATH = BASE + "/encryption-key"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    gateway = FakeGateway(tmp_path / "gateway", "org-a", ORG)
    signer = ed25519.Ed25519PrivateKey.generate()
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    account = "0x" + "ab" * 20
    manifest = {"schema_version": 1, "org_id": "0x" + "ee" * 32, "keys": {
        "encryption": {"kid": "enc-existing-legacy-id", "alg": "RSA-OAEP-256", "modulus_bits": 3072,
                       "fingerprint_sha256": "0x" + hashlib.sha256(pem).hexdigest()},
        "request_signing": {"kid": "req-existing-id", "alg": "Ed25519",
                            "public_key": base64.urlsafe_b64encode(signer.public_key().public_bytes_raw()).decode().rstrip("=")},
        "transaction": {"address": account}}}
    files = {"identity.json": json.dumps(dict(org_id=ORG, org_slug="org-a", publisher_account=account,
                                            provisioned_org_id=manifest["org_id"])).encode(),
             "manifest.json": json.dumps(manifest).encode(), "rsa.pub": pem,
             "request.key": signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption())}
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    env = {"ORG_SLUG": "org-a", "ORG_ID": ORG, "DATA_DIR": str(tmp_path / "data"),
        "GATEWAY_PUBLIC_KEY_FILE": str(gateway.public_key_file), "DIRECTORY_URL": "https://directory.test",
        "DIRECTORY_CA_FILE": ssl.get_default_verify_paths().cafile or certifi.where(),
        "DIRECTORY_COORDINATOR_ORG_ID": COORDINATOR, "DIRECTORY_IDENTITY_FILE": str(tmp_path / "identity.json"),
        "DIRECTORY_KEY_MANIFEST_FILE": str(tmp_path / "manifest.json"), "DIRECTORY_RSA_PUBLIC_FILE": str(tmp_path / "rsa.pub"),
        "DIRECTORY_REQUEST_SIGNING_KEY_FILE": str(tmp_path / "request.key")}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    state = {"status": None, "calls": [], "extra": False, "replayed": False}

    def upstream(request):
        headers, body = dict(request.headers), request.content
        verify_request(signer.public_key(), headers["cti-share-signature"], chain_id=20261, org_id=ORG,
            kid="req-existing-id", recipient_org_id=COORDINATOR, method=request.method,
            target=request.url.raw_path.decode(), body=body, date=headers["cti-share-date"], nonce=headers["cti-share-nonce"])
        assert headers["cti-share-content-sha256"] == hashlib.sha256(body).hexdigest()
        state["calls"].append(request)
        if state["status"]:
            return httpx.Response(state["status"], json={"code": "ORG_NOT_ACTIVE", "detail": "upstream-private-detail"})
        if request.url.path == "/api/v1/directory/organizations":
            return httpx.Response(200, json={"items": state.get("listing_entries", []),
                                            "signed_at": "2026-12-10T10:00:00Z"})
        target_org = request.url.path.split("/")[5]
        entry = dict(org_id=target_org, publisher_account=account, kid="enc-existing-legacy-id", alg="RSA-OAEP-256",
            modulus_bits=3072, public_key_pem=pem.decode(), fingerprint_sha256=public_key_fingerprint(key),
            not_before=state.get("not_before", "2026-12-09T10:00:00Z"))
        if state.get("organization_entry"):
            entry = dict(org_id=target_org, display_name="Recipient", status="active", publisher_account=account,
                exchange_endpoint="https://recipient.example/exchange/v1",
                encryption_keys=[{k: entry[k] for k in ("kid", "alg", "modulus_bits", "public_key_pem", "fingerprint_sha256", "not_before")}],
                request_signing_keys=[{**manifest["keys"]["request_signing"], "not_before": "2026-12-09T10:00:00Z"}],
                created_at="2026-12-09T10:00:00Z", updated_at="2026-12-09T10:00:00Z")
        if state["extra"]:
            entry["private_key"] = "must never reach browser"
        if request.method == "POST":
            principal = ServiceTokenAuthenticator(PublicKeyFile(gateway.public_key_file), service="admin",
                org_slug="org-a", org_id=ORG)(headers, {})
            assert principal.role == "org_admin"
            assert json.loads(body)["kid"] == manifest["keys"]["encryption"]["kid"]
            assert "x-ztc-admin-delegation" not in headers
        return httpx.Response(201 if request.method == "POST" else 200, json=entry,
                              headers={"Idempotency-Replayed": str(state["replayed"]).lower()})

    app = create_app(directory_transport=httpx.MockTransport(upstream))
    with TestClient(app, base_url="https://org-a.localhost") as client:
        yield dict(client=client, app=app, gateway=gateway, signer=signer, state=state,
                   directory=tmp_path, files=files, monkeypatch=monkeypatch)


def headers(lab, *, delegate=True, **overrides):
    values = lab["gateway"].headers("org_admin", "sharing", user_id="admin")
    if delegate:
        values[DELEGATION] = "Bearer " + lab["gateway"].token("org_admin", "admin", user_id="admin")
    values.update(overrides)
    return values


def publish(lab, operation=None, **overrides):
    operation = operation or str(uuid.uuid4())
    return lab["client"].post(PATH, json={"operation_id": operation},
        headers={**headers(lab, **overrides), "Idempotency-Key": operation})


def test_legacy_fingerprint_is_explicit_and_no_manifest_key_or_kid_is_changed(lab):
    response = lab["client"].get(PATH, headers=headers(lab, delegate=False))
    assert response.status_code == 200
    candidate = response.json()
    assert candidate["metadata_migration_required"] is True
    assert candidate["fingerprint_sha256"] != candidate["provisioned_fingerprint_sha256"]
    assert candidate["kid"] == "enc-existing-legacy-id"
    assert "PRIVATE KEY" not in response.text and "request_signing" not in response.text
    (lab["directory"] / "rsa.pub").write_bytes(lab["files"]["rsa.pub"].replace(b"\n", b"\r\n"))
    assert lab["client"].get(PATH, headers=headers(lab)).json() == candidate
    assert (lab["directory"] / "manifest.json").read_bytes() == lab["files"]["manifest.json"]
    assert (lab["directory"] / "request.key").read_bytes() == lab["files"]["request.key"]


def test_publication_signs_exact_bytes_and_retry_refreshes_nonce(lab):
    operation = str(uuid.uuid4())
    first = publish(lab, operation)
    assert first.status_code == 201, first.text
    lab["state"]["replayed"] = True
    second = publish(lab, operation)
    assert second.json() == first.json() and second.headers["idempotency-replayed"] == "true"
    one, two = lab["state"]["calls"]
    assert one.content == two.content
    assert one.headers["cti-share-nonce"] != two.headers["cti-share-nonce"]
    assert one.headers["cti-share-signature"] != two.headers["cti-share-signature"]
    assert one.headers["authorization"] not in first.text
    assert first.headers["location"].startswith(BASE)


def test_merged_admin_screen_uses_provisioned_identity_and_same_delegation_checks(lab):
    from app.main import KEY_PATH
    operation = str(uuid.uuid4())
    screen_headers = headers(lab)
    screen_headers[DELEGATION] = screen_headers[DELEGATION].removeprefix("Bearer ")
    response = lab["client"].post(KEY_PATH, headers={**screen_headers, "Idempotency-Key": operation})
    assert response.status_code == 201, response.text
    state = lab["client"].get(KEY_PATH, headers=headers(lab, delegate=False))
    assert state.status_code == 200 and state.json()["published"] is True
    assert state.json()["fingerprint_sha256"] == response.json()["fingerprint_sha256"]
    assert (lab["directory"] / "manifest.json").read_bytes() == lab["files"]["manifest.json"]
    invalid = dict(screen_headers)
    invalid[DELEGATION] = lab["gateway"].token("org_admin", "admin", user_id="another-admin")
    count = len(lab["state"]["calls"])
    assert lab["client"].post(KEY_PATH, headers={**invalid, "Idempotency-Key": str(uuid.uuid4())}).status_code == 403
    assert len(lab["state"]["calls"]) == count


def test_merged_directory_listing_verifies_keys_with_provisioned_signer(lab):
    from app.main import DIRECTORY_PATH
    published = publish(lab).json()
    key = {name: published[name] for name in
           ("kid", "alg", "modulus_bits", "public_key_pem", "fingerprint_sha256", "not_before")}
    entry = {"org_id": ORG, "display_name": "Our organisation", "status": "active", "encryption_keys": [key]}
    lab["state"]["listing_entries"] = [entry, {**entry, "org_id": "invalid"},
                                        {**entry, "org_id": "0x" + "bb" * 32, "status": "suspended"}]
    response = lab["client"].get(DIRECTORY_PATH, headers=headers(lab, delegate=False))
    assert response.status_code == 200, response.text
    assert response.json()["items"] == [{"org_id": ORG, "display_name": "Our organisation",
        "kid": key["kid"], "fingerprint_sha256": key["fingerprint_sha256"], "own": True}]
    assert "public_key_pem" not in response.text
    assert lab["state"]["calls"][-1].url.path == "/api/v1/directory/organizations"


@pytest.mark.parametrize("kind", ["missing", "wrong-user", "wrong-role", "wrong-audience", "wrong-organization", "forged"])
def test_missing_or_confused_admin_delegation_never_reaches_directory(lab, kind):
    token_args = dict(user_id="admin")
    role, audience = "org_admin", "admin"
    if kind == "wrong-user": token_args["user_id"] = "other"
    if kind == "wrong-role": role = "reader"
    if kind == "wrong-audience": audience = "sharing"
    if kind == "wrong-organization": token_args["org_id"] = "0x" + "bb" * 32
    value = "Bearer " + lab["gateway"].token(role, audience, **token_args)
    if kind == "missing": value = ""
    if kind == "forged": value = "Bearer attacker"
    assert publish(lab, **{DELEGATION: value}).status_code in (401, 403)
    assert lab["state"]["calls"] == []


def test_cross_org_read_is_signed_and_remote_errors_and_extra_fields_are_sanitized(lab):
    target = BASE + "/organizations/" + "0x" + "bb" * 32 + "/encryption-keys/enc-existing-legacy-id"
    assert lab["client"].get(target, headers=headers(lab, delegate=False)).status_code == 200
    lab["state"]["status"] = 403
    refused = lab["client"].get(target, headers=headers(lab))
    assert refused.status_code == 403 and refused.json()["code"] == "ORG_NOT_ACTIVE"
    assert "upstream-private-detail" not in refused.text
    lab["state"].update(status=None, extra=True)
    response = lab["client"].get(target, headers=headers(lab))
    assert response.status_code == 500 and "must never reach browser" not in response.text


def test_configuration_mismatches_private_material_and_untrusted_command_fields_fail_closed(lab):
    manifest_path = lab["directory"] / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["keys"]["encryption"]["fingerprint_sha256"] = "not-a-public-fingerprint"
    manifest_path.write_text(json.dumps(manifest))
    assert lab["client"].get(PATH, headers=headers(lab)).status_code == 500
    manifest_path.write_bytes(lab["files"]["manifest.json"])
    (lab["directory"] / "request.key").write_bytes(lab["gateway"].key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    assert publish(lab).status_code == 500
    operation = str(uuid.uuid4())
    response = lab["client"].post(PATH, json={"operation_id": operation, "org_id": ORG},
                                 headers={**headers(lab), "Idempotency-Key": operation})
    assert response.status_code == 422
    assert lab["state"]["calls"] == []


def test_calendar_invalid_response_is_refused_despite_matching_timestamp_pattern(lab):
    lab["state"]["not_before"] = "2026-02-30T10:00:00Z"
    target = BASE + "/organizations/" + ORG + "/encryption-keys/enc-existing-legacy-id"
    response = lab["client"].get(target, headers=headers(lab))
    assert response.status_code == 500
    assert "2026-02-30" not in response.text


def test_duplicate_operation_id_fields_are_refused_before_any_directory_call(lab):
    operation = str(uuid.uuid4())
    body = '{"operation_id":"' + operation + '","operation_id":"' + operation + '"}'
    response = lab["client"].post(PATH, content=body,
        headers={**headers(lab), "Content-Type": "application/json", "Idempotency-Key": operation})
    assert response.status_code == 422
    assert lab["state"]["calls"] == []


def test_recipient_verification_reuses_provisioned_signer_and_strict_public_response(lab):
    lab["state"]["organization_entry"] = True
    verified = lab["app"].state.directory.verify(ORG)
    assert verified.kid == "enc-existing-legacy-id"
    assert verified.org_id == ORG
    request = lab["state"]["calls"][-1]
    assert request.url.path == "/api/v1/directory/organizations/" + ORG
    assert request.headers["cti-share-kid"] == "req-existing-id"
    assert "authorization" not in request.headers
    lab["state"]["extra"] = True
    from app.directory import DirectoryUnavailable
    with pytest.raises(DirectoryUnavailable):
        lab["app"].state.directory.verify(ORG)
    assert (lab["directory"] / "request.key").read_bytes() == lab["files"]["request.key"]


def test_legacy_recipient_configuration_is_preserved_but_partial_publication_config_never_falls_back(lab):
    from app.config import ConfigError, load_settings
    patch = lab["monkeypatch"]
    for name in ("DIRECTORY_IDENTITY_FILE", "DIRECTORY_KEY_MANIFEST_FILE", "DIRECTORY_RSA_PUBLIC_FILE", "DIRECTORY_REQUEST_SIGNING_KEY_FILE"):
        patch.delenv(name)
    raw = lab["directory"] / "legacy-request.key"
    raw.write_bytes(lab["signer"].private_bytes_raw())
    patch.setenv("REQUEST_SIGNING_KEY_FILE", str(raw))
    patch.setenv("REQUEST_SIGNING_KID", "req-existing-id")
    patch.setenv("CHAIN_ID", "20261")
    assert load_settings().directory is None
    from app.directory import HttpDirectory
    app = create_app()
    assert isinstance(app.state.directory, HttpDirectory)
    patch.setenv("DIRECTORY_IDENTITY_FILE", str(lab["directory"] / "identity.json"))
    with pytest.raises(ConfigError):
        load_settings()
