"""Operator acceptance helper: real factories and owner-local signatures, never a mock service.

Secrets enter auxiliary commands through stdin and leave only through an anonymous pipe to the
operator runner. No credential, request signature or private-key value is logged or persisted here.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import sys


def main():
    service, action, filename = sys.argv[1:4]
    config = json.loads(Path(filename).read_text(encoding="utf-8"))
    os.environ.update(config["env"])
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "services" / service))
    if action == "serve":
        from app.main import create_app
        import uvicorn
        options = dict(host="127.0.0.1", port=config["port"], access_log=False,
                       log_level="warning", proxy_headers=False)
        if "tls_cert" in config:
            options.update(ssl_certfile=config["tls_cert"], ssl_keyfile=config["tls_key"])
        uvicorn.run(create_app(), **options)
        return
    payload = json.load(sys.stdin)
    if action == "create-user" and service == "gateway":
        from app.accounts import create_user, open_store
        from app.config import load_settings
        settings = load_settings()
        store = open_store(settings)
        try:
            old = store.get_user_by_username(payload["username"])
            if old is None:
                create_user(settings, store, payload["username"], payload["role"], payload["password"])
            elif old.role != payload["role"] or old.disabled:
                raise ValueError("Existing acceptance user differs")
        finally:
            store.close()
        result = {"ok": True}
    elif action == "recipient-key" and service == "sharing":
        from app.config import load_settings
        from app.directory import DirectoryClient
        verified = DirectoryClient(load_settings()).verify(payload["org_id"])
        result = {name: getattr(verified, name) for name in
                  ("org_id", "display_name", "kid", "fingerprint_sha256")}
    elif action == "account-proof" and service == "blockchain":
        from eth_account import Account
        from eth_account.messages import encode_defunct
        account = Account.from_key(Path(os.environ["TX_KEY_FILE"]).read_text().strip())
        result = {"signature": "0x" + bytes(account.sign_message(encode_defunct(text=payload["message"])).signature).hex()}
    elif action in ("gateway-fingerprint", "delegation") and service == "gateway":
        from cryptography.hazmat.primitives import serialization
        from ztc_auth import ServiceTokenIssuer
        from app.config import load_settings
        settings = load_settings()
        # Observation must never create/replace a Gateway key.
        path = settings.data_dir / "keys" / "service-token-ed25519.key"
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(path.read_bytes())
        if action == "gateway-fingerprint":
            result = {"fingerprint_sha256": "0x" + hashlib.sha256(key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()}
        else:
            from app.main import create_app
            from app.sessions import COOKIE_NAME
            principal = create_app().state.sessions.authenticate({}, {COOKIE_NAME: payload["cookie"]})
            if principal.role != "org_admin":
                raise ValueError("org_admin required")
            result = {"delegation": "Bearer " + ServiceTokenIssuer(key, settings.org_slug).issue(principal, "admin")}
    elif action == "directory-request" and service == "sharing":
        import httpx
        from ctishare_crypto import sign_request
        from app.config import load_settings
        from app.directory import DirectoryClient
        client = DirectoryClient(load_settings())
        _, kid, key = client.material(signing=True)
        c = client.config
        body = payload.get("body", "").encode()
        method, target = payload["method"], payload["target"]
        date = payload.get("date") or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        nonce = payload.get("nonce") or secrets.token_urlsafe(16)
        org = payload.get("claimed_org_id", client.org_id)
        signature = sign_request(key, chain_id=c["CHAIN_ID"], org_id=org, kid=payload.get("signing_kid", kid),
            recipient_org_id=c["DIRECTORY_COORDINATOR_ORG_ID"], method=method, target=target,
            body=body, date=date, nonce=nonce)
        headers = {"CTI-Share-Org": org, "CTI-Share-Kid": payload.get("signing_kid", kid), "CTI-Share-Date": date,
            "CTI-Share-Nonce": nonce, "CTI-Share-Content-SHA256": hashlib.sha256(body).hexdigest(),
            "CTI-Share-Signature": signature, "Content-Type": "application/json"}
        if payload.get("delegation"):
            headers["Authorization"] = payload["delegation"]
        if payload.get("operation_id"):
            headers["Idempotency-Key"] = payload["operation_id"]
        context = ssl.create_default_context(cafile=c["DIRECTORY_CA_FILE"])
        with httpx.Client(verify=context, trust_env=False, timeout=20, follow_redirects=False) as http:
            response = http.request(method, c["DIRECTORY_URL"] + target, headers=headers, content=body)
        data = response.json()
        result = {"status": response.status_code, "code": data.get("code"), "nonce": nonce, "date": date}
        if response.status_code in (200, 201):
            result["entry"] = data
    elif action in ("ledger-submit", "ledger-get") and service == "admin":
        from app.main import create_app
        ledger = create_app().state.membership.ledger
        if action == "ledger-submit":
            response = ledger.client.post(ledger.base_url + "/internal/chain/transactions", json=payload["body"],
                headers=ledger._headers(**{"Idempotency-Key": payload["operation_id"]}))
            if response.status_code != 202:
                raise ValueError("Ledger submission refused")
            result = response.json()
        else:
            result = ledger.get(payload["operation_id"])
    else:
        raise ValueError("Unsupported owner/action")
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Frame locations aid diagnosis without exception messages, source lines or local values.
        import traceback
        frames = [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                  for frame in traceback.extract_tb(error.__traceback__)]
        print(json.dumps({"error": type(error).__name__, "frames": frames}), file=sys.stderr)
        raise SystemExit(1)
