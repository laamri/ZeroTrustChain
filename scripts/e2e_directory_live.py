"""US-014 -> US-015 -> US-020 acceptance on the existing Besu network, without mocks.

Requires existing US-005 A/B/D keys and a compatible US-012 deployment. Never generates,
replaces or deletes organization keys, validator keys, deployments or chain data.
Private acceptance state and logs stay outside Git. Only public evidence is exported.
"""
import argparse
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
for extra in ("libs/ztc_auth", "libs/ztc_chain", "tools/contracts"):
    sys.path.insert(0, str(ROOT / extra))

import httpx
from cryptography.hazmat.primitives import serialization
from ctishare_crypto import public_key_fingerprint
from ztc_chain import compat, manifest as mf

MEMBERSHIP = "/api/v1/admin/membership-requests"
LOCAL_KEY = "/api/v1/sharing/directory/encryption-key"
WORKER = ROOT / "tests/directory_integration/live_worker.py"


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def outside(path):
    path = Path(path).resolve()
    if path == ROOT or ROOT in path.parents:
        raise ValueError("Private operator state and keys must stay outside Git")
    return path


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    temp.chmod(0o600)
    os.replace(temp, path)


class Acceptance:
    def __init__(self, args):
        self.args = args
        self.state_dir, self.secrets_dir = outside(args.state_dir), outside(args.secrets_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "acceptance-state.json"
        self.state = json.loads(self.state_file.read_text()) if self.state_file.exists() else {"organizations": {}, "configs": {}}
        self.results, self.transactions, self.processes, self.clients = [], [], {}, []
        self.completed = False
        self.env = os.environ.copy()
        # No dependency injection, test sources, inherited admission provider or development credentials.
        for name in list(self.env):
            if name.startswith(("DIRECTORY_", "ADMISSION_", "ZTC_LIVE_")) or name in (
                    "BLOCKCHAIN_URL", "GOVERNANCE_KEY_FILE", "TX_KEY_FILE", "SERVICE_TOKEN_PUBLIC_DIR"):
                self.env.pop(name, None)
        self.env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1",
            PYTHONPATH=os.pathsep.join(str(ROOT / p) for p in ("libs/ztc_auth", "libs/ztc_chain", "tools/contracts")),
            ZTC_ROLE_MATRIX_FILE=str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"),
            ZTC_CONTRACT_SCHEMAS_DIR=str(ROOT / "Docs/contracts/v1/schemas"),
            DIRECTORY_CONTRACTS_DIR=str(ROOT / "Docs/contracts"))
        self.manifest = mf.load(args.manifest)
        if any(c["mock"] for c in self.manifest["contracts"].values()):
            raise ValueError("Mock contracts are forbidden for acceptance")
        self.w3 = compat.connect(args.rpc)
        identity = compat.require_compatible(self.manifest, self.w3, expected_chain_id=20261)
        if self.state.get("genesis") not in (None, identity.genesis_hash):
            raise ValueError("Existing acceptance state belongs to another chain; refusing reset")
        self.state["genesis"] = identity.genesis_hash
        self.registry = self.w3.eth.contract(address=self.manifest["contracts"]["OrganizationRegistry"]["address"],
                                            abi=self.manifest["contracts"]["OrganizationRegistry"]["abi"])
        self.public = {}
        for org in ("A", "B", "D"):
            directory = self.secrets_dir / org
            manifest = json.loads((directory / "manifest.json").read_text())
            for name in ("encryption_private.pem", "request_signing_private.pem", "transaction_private.hex", "validator_private.hex"):
                if not (directory / "private" / name).is_file():
                    raise ValueError(f"Missing US-005 key for {org}")
            pem = (directory / "public/encryption_public.pem").read_text()
            key = serialization.load_pem_public_key(pem.encode())
            self.public[org] = dict(manifest=manifest, pem=pem, fingerprint=public_key_fingerprint(key),
                account=manifest["keys"]["transaction"]["address"], kid=manifest["keys"]["encryption"]["kid"])
        if self.public["D"]["account"].lower() != self.manifest["governance"].lower():
            raise ValueError("US-005 D is not the deployed governance account")
        self.source_hashes = self.public_hashes()
        self.save()

    def public_hashes(self):
        return {f"{org}/{name}": hashlib.sha256((self.secrets_dir / org / name).read_bytes()).hexdigest()
                for org in ("A", "B", "D") for name in ("manifest.json", "public/encryption_public.pem", "public/request_signing_public.pem")}

    def save(self):
        write_json(self.state_file, self.state)

    def record(self, name, ok, **observed):
        self.results.append(dict(check=name, ok=bool(ok), **observed))
        print(f"[{'OK' if ok else 'FAIL'}] {name}", flush=True)
        if not ok:
            raise AssertionError(name)

    def config(self, name, service, env, tls=False):
        previous = self.state["configs"].get(name)
        config = dict(service=service, port=previous["port"] if previous else port(), env=env)
        if tls:
            config.update(tls_cert=str(self.state_dir / "tls/server.pem"), tls_key=str(self.state_dir / "tls/server.key"))
        path = self.state_dir / (name + ".json")
        if previous is not None and previous != config:
            raise ValueError(f"Existing operator configuration differs: {name}")
        self.state["configs"][name] = config
        write_json(path, config)
        self.save()
        return path

    def helper(self, name, action, payload=None):
        config = self.state["configs"][name]
        result = subprocess.run([sys.executable, "-B", str(WORKER), config["service"], action, str(self.state_dir / (name + ".json"))],
            input=json.dumps(payload or {}), capture_output=True, text=True, encoding="utf-8", env=self.env, cwd=ROOT)
        if result.returncode:
            raise RuntimeError(f"Owner-local command failed: {name}/{action}; no private output displayed")
        return json.loads(result.stdout)

    def base(self, name):
        config = self.state["configs"][name]
        return f"{'https' if 'tls_cert' in config else 'http'}://127.0.0.1:{config['port']}"

    def start(self, name, health):
        config = self.state["configs"][name]
        log = (self.state_dir / (name + ".log")).open("ab")
        process = subprocess.Popen([sys.executable, "-B", str(WORKER), config["service"], "serve", str(self.state_dir / (name + ".json"))],
            env=self.env, cwd=ROOT, stdout=log, stderr=log, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        log.close()
        self.processes[name] = process
        with httpx.Client(verify=self.context, trust_env=False) as client:
            for _ in range(250):
                if process.poll() is not None:
                    raise RuntimeError(f"Service stopped before readiness: {name}; inspect protected operator logs")
                try:
                    if client.get(self.base(name) + health, timeout=1).status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                time.sleep(0.1)
        raise RuntimeError(f"Readiness timed out: {name}")

    def stop(self, name):
        process = self.processes.pop(name, None)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def login(self, name, role):
        credential = self.state.setdefault("credentials", {}).setdefault(name + "-" + role, secrets.token_urlsafe(24))
        self.save()
        username = "us020-" + role
        self.helper(name, "create-user", dict(username=username, role=role, password=credential))
        client = httpx.Client(base_url=self.base(name), verify=self.context, trust_env=False, timeout=30)
        self.clients.append(client)
        response = client.post("/api/v1/auth/login", json=dict(username=username, password=credential))
        self.record(name + " session " + role, response.status_code == 204, http_status=response.status_code)
        return client

    def receipt(self, tx_hash, label):
        receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        tx = self.w3.eth.get_transaction(tx_hash)
        self.record(label, receipt["status"] == 1 and tx["from"].lower() == self.public["D"]["account"].lower(),
                    tx_hash=tx_hash, block_number=receipt["blockNumber"])
        self.transactions.append(dict(kind=label, tx_hash=tx_hash, block_number=receipt["blockNumber"],
            status=receipt["status"], sender=tx["from"], to=tx["to"]))

    def bootstrap(self):
        tls, ca = self.state_dir / "tls", self.state_dir / "ca"
        tls.mkdir(exist_ok=True)
        ca.mkdir(exist_ok=True)
        if not any((p.exists() for p in (tls / "server.key", tls / "server.pem", ca / "ca.pem"))):
            command = [sys.executable, "-B", str(ROOT / "scripts/dev_admin_tls.py"), "--tls-dir", str(tls), "--ca-dir", str(ca)]
            subprocess.run(command, env=self.env, cwd=ROOT, check=True, capture_output=True)
        elif not all(p.is_file() for p in (tls / "server.key", tls / "server.pem", ca / "ca.pem")):
            raise ValueError("Partial TLS configuration; no automatic replacement allowed")
        self.context = ssl.create_default_context(cafile=str(ca / "ca.pem"))
        org_d = self.public["D"]["manifest"]["org_id"]
        public_d = self.state_dir / "gateway-d-public"
        caller_public = self.state_dir / "admin-caller-public"
        shared = dict(ORG_SLUG="org-d", ORG_ID=org_d, ORG_KIND="governance", CHAIN_ID="20261")
        chain_path = self.config("blockchain-d", "blockchain", {**shared, "DATA_DIR": str(self.state_dir / "blockchain-d"),
            "CHAIN_RPC_URL": self.args.rpc, "CHAIN_MANIFEST_FILE": str(Path(self.args.manifest).resolve()),
            "GOVERNANCE_KEY_FILE": str(self.secrets_dir / "D/private/transaction_private.hex"),
            "CALLER_PUBLIC_KEY_DIR": str(caller_public), "ALLOWED_CALLERS": "admin"})
        self.config("admin-d", "admin", {**shared, "DATA_DIR": str(self.state_dir / "admin-d"),
            "DIRECTORY_COORDINATOR_ORG_ID": org_d, "CHAIN_RPC_URL": self.args.rpc,
            "CHAIN_MANIFEST_FILE": str(Path(self.args.manifest).resolve()), "BLOCKCHAIN_URL": self.base("blockchain-d"),
            "ADMIN_CALLER_PUBLIC_DIR": str(caller_public), "GATEWAY_PUBLIC_KEY_FILE": str(public_d / "service-token-ed25519.pub")}, tls=True)
        gateway_d_data = outside(self.args.gateway_d_data_dir) if self.args.gateway_d_data_dir else self.state_dir / "gateway-d"
        if self.args.gateway_d_data_dir and not (gateway_d_data / "keys/service-token-ed25519.key").is_file():
            raise ValueError("Explicit existing Gateway D directory has no key; refusing implicit initialization")
        self.config("gateway-d", "gateway", {**shared, "DATA_DIR": str(gateway_d_data),
            "ADMIN_URL": self.base("admin-d"), "ADMIN_CA_FILE": str(ca / "ca.pem"), "SERVICE_TOKEN_PUBLIC_DIR": str(public_d)}, tls=True)
        self.start("gateway-d", "/internal/gateway/health")
        self.start("blockchain-d", "/internal/chain/health")
        self.start("admin-d", "/internal/admin/health")
        self.coordinator = self.login("gateway-d", "coordinator")

    def admit(self, org):
        public = self.public[org]
        record = self.state["organizations"].setdefault(org, {})
        if not record.get("request_id"):
            m = public["manifest"]
            signing = m["keys"]["request_signing"]
            dossier = dict(legal_name="US020 acceptance " + org, contact_email=f"us020-{org.lower()}@acceptance.test",
                display_name="US020 acceptance " + org, exchange_endpoint=f"https://org-{org.lower()}.acceptance.test/exchange/v1",
                encryption_key=dict(kid=public["kid"], alg="RSA-OAEP-256", public_key_pem=public["pem"],
                    fingerprint_sha256=public["fingerprint"], not_before=m["created_at"]),
                request_signing_key=dict(kid=signing["kid"], alg="Ed25519", public_key=signing["public_key"], not_before=m["created_at"]),
                publisher_account=public["account"])
            with httpx.Client(verify=self.context, trust_env=False) as anonymous:
                response = anonymous.post(self.base("gateway-d") + MEMBERSHIP, json=dossier)
            self.record(org + " membership deposited", response.status_code == 201, http_status=response.status_code)
            record.update(response.json())
            self.save()
        request_path = MEMBERSHIP + "/" + record["request_id"]
        detail = self.coordinator.get(request_path).json()
        tracking = {"Authorization": "Bearer " + record["tracking_token"]}
        if detail["status"] == "pending" and not detail["account_proof"]["verified"]:
            self.config("proof-" + org.lower(), "blockchain", {"TX_KEY_FILE": str(self.secrets_dir / org / "private/transaction_private.hex")})
            challenge = self.coordinator.post(request_path + "/account-challenge", headers=tracking).json()
            proof = self.helper("proof-" + org.lower(), "account-proof", {"message": challenge["message"]})
            response = self.coordinator.post(request_path + "/account-proof", headers=tracking,
                json=dict(nonce=challenge["nonce"], signature=proof["signature"]))
            self.record(org + " EIP-191 account proof", response.status_code == 200, http_status=response.status_code)
            repeated = self.coordinator.post(request_path + "/account-proof", headers=tracking,
                json=dict(nonce=challenge["nonce"], signature=proof["signature"]))
            self.record(org + " account proof replay refused", repeated.status_code == 422, http_status=repeated.status_code)
        if detail["status"] == "pending":
            operation = record.setdefault("approval_operation", str(uuid.uuid4()))
            self.save()
            response = self.coordinator.patch(request_path, json=dict(decision="approve", reason="Synthetic acceptance dossier verified by operator",
                org_slug="org-" + org.lower(), documents_verified=True), headers={"Idempotency-Key": operation})
            self.record(org + " approval submitted", response.status_code == 202, http_status=response.status_code)
        for _ in range(200):
            response = self.coordinator.get(request_path)
            detail = response.json()
            if detail.get("status") == "approved":
                break
            time.sleep(0.3)
        self.record(org + " admission confirmed", detail.get("status") == "approved")
        admission = detail["admission"]
        account, status = self.registry.functions.getOrganization(bytes.fromhex(admission["org_id"][2:])).call()
        self.record(org + " registry account and active status", account.lower() == public["account"].lower() and status == 1,
                    org_id=admission["org_id"], publisher_account=account, registry_status=status)
        self.receipt(admission["tx_hash"], org + " admission receipt")
        events = self.registry.events.OrganizationRegistered().process_receipt(self.w3.eth.get_transaction_receipt(admission["tx_hash"]))
        self.record(org + " admission event matches dossier", any(
            compat.to_hex(event["args"]["orgId"]) == admission["org_id"]
            and event["args"]["publisher"].lower() == public["account"].lower()
            and event["args"]["actor"].lower() == self.public["D"]["account"].lower() for event in events))
        record.update(org_id=admission["org_id"], admission_tx=admission["tx_hash"], kid=public["kid"])
        self.save()

    def participant(self, org):
        lower, public = org.lower(), self.public[org]
        admitted = self.state["organizations"][org]["org_id"]
        binding = dict(org_id=admitted, org_slug="org-" + lower, publisher_account=public["account"],
                       provisioned_org_id=public["manifest"]["org_id"])
        path = self.state_dir / ("binding-" + lower + ".json")
        if path.exists() and json.loads(path.read_text()) != binding:
            raise ValueError("Existing identity binding differs; refusing implicit migration")
        write_json(path, binding)
        gateway_public = self.state_dir / ("gateway-" + lower + "-public")
        self.config("sharing-" + lower, "sharing", dict(ORG_SLUG="org-" + lower, ORG_ID=admitted,
            DATA_DIR=str(self.state_dir / ("sharing-" + lower)), DIRECTORY_URL=self.base("admin-d"),
            DIRECTORY_CA_FILE=str(self.state_dir / "ca/ca.pem"), DIRECTORY_COORDINATOR_ORG_ID=self.public["D"]["manifest"]["org_id"],
            DIRECTORY_IDENTITY_FILE=str(path), DIRECTORY_KEY_MANIFEST_FILE=str(self.secrets_dir / org / "manifest.json"),
            DIRECTORY_RSA_PUBLIC_FILE=str(self.secrets_dir / org / "public/encryption_public.pem"),
            DIRECTORY_REQUEST_SIGNING_KEY_FILE=str(self.secrets_dir / org / "private/request_signing_private.pem"),
            GATEWAY_PUBLIC_KEY_FILE=str(gateway_public / "service-token-ed25519.pub")))
        self.config("gateway-" + lower, "gateway", dict(ORG_SLUG="org-" + lower, ORG_ID=admitted, ORG_KIND="participant",
            DATA_DIR=str(self.state_dir / ("gateway-" + lower)), SERVICE_TOKEN_PUBLIC_DIR=str(gateway_public),
            SHARING_URL=self.base("sharing-" + lower)), tls=True)
        self.start("sharing-" + lower, "/internal/sharing/health")
        self.start("gateway-" + lower, "/internal/gateway/health")
        client = self.login("gateway-" + lower, "org_admin")
        # Independent provenance: derive the public fingerprint in the running Gateway's own owner context,
        # then verify the exported public file through the real administrative CLI.
        fingerprint = self.helper("gateway-" + lower, "gateway-fingerprint")["fingerprint_sha256"]
        config = self.state["configs"]["admin-d"]
        env = {**self.env, **config["env"]}
        command = [sys.executable, "-B", str(ROOT / "scripts/admin_service.py"), "enroll-gateway", "--org-id", admitted,
            "--org-slug", "org-" + lower, "--publisher-account", public["account"], "--public-key-file",
            str(gateway_public / "service-token-ed25519.pub"), "--verified-fingerprint", fingerprint,
            "--verified-source", "Controlled local acceptance deployment; independent owner-derived Gateway fingerprint",
            "--operator", "us020-local-acceptance", "--acknowledge-verified-provenance"]
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
        self.record(org + " administrative Gateway enrollment", result.returncode == 0, exit_code=result.returncode,
                    gateway_public_fingerprint=fingerprint)
        response = client.get(LOCAL_KEY)
        self.record(org + " provisioned key and preserved kid", response.status_code == 200
            and response.json()["kid"] == public["kid"] and response.json()["fingerprint_sha256"] == public["fingerprint"],
            kid=public["kid"], fingerprint_sha256=public["fingerprint"])
        return client

    def signed(self, org, method, target, data=None, **extra):
        payload = dict(method=method, target=target, **extra)
        if data is not None:
            payload["body"] = json.dumps(data, sort_keys=True, separators=(",", ":"))
            payload["operation_id"] = data.get("operation_id")
        return self.helper("sharing-" + org.lower(), "directory-request", payload)

    def declaration(self, org, **overrides):
        p = self.public[org]
        return {**dict(operation_id=str(uuid.uuid4()), kid=p["kid"], alg="RSA-OAEP-256", public_key_pem=p["pem"],
                    fingerprint_sha256=p["fingerprint"]), **overrides}

    def additional(self, a, b, path_a, path_b):
        """Additional real refusal cases; retain the first full-journey report separately."""
        unknown = "0x" + "9c" * 32
        self.record("Unknown organization refused", a.get(
            f"/api/v1/sharing/directory/organizations/{unknown}/encryption-keys/{self.public['B']['kid']}").status_code == 404)
        delegation = self.helper("gateway-a", "delegation", {"cookie": a.cookies.get("__Host-cti_session")})["delegation"]
        operation = self.state["organizations"]["A"]["publication_operation"]
        for label, data, extra, status, code in (
            ("Forged Gateway token refused", self.declaration("A"), {"delegation": "Bearer invalid"}, 401, "UNAUTHENTICATED"),
            ("Changed body with same operation refused", self.declaration("A", operation_id=operation, kid="enc-other-version"),
                {"delegation": delegation}, 409, "IDEMPOTENCY_CONFLICT")):
            reply = self.signed("A", "POST", path_a, data, **extra)
            self.record(label, reply["status"] == status and reply["code"] == code, http_status=reply["status"], code=reply["code"])
        for org in ("A", "B"):
            record = self.state["organizations"][org]
            exported = self.state_dir / ("gateway-" + org.lower() + "-public/service-token-ed25519.pub")
            fingerprint = self.helper("gateway-" + org.lower(), "gateway-fingerprint")["fingerprint_sha256"]
            command = [sys.executable, "-B", str(ROOT / "scripts/admin_service.py"), "enroll-gateway",
                "--org-id", record["org_id"], "--org-slug", "org-" + org.lower(),
                "--publisher-account", self.public[org]["account"], "--public-key-file", str(exported),
                "--verified-fingerprint", fingerprint, "--verified-source", "Controlled owner verification",
                "--operator", "us020-local-acceptance"]
            env = {**self.env, **self.state["configs"]["admin-d"]["env"]}
            refused = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
            self.record(org + " Gateway enrollment without provenance attestation refused", refused.returncode == 2)
            invalid = command.copy()
            invalid[invalid.index("--verified-fingerprint") + 1] = "0x" + "00" * 32
            refused = subprocess.run(invalid + ["--acknowledge-verified-provenance"], cwd=ROOT, env=env,
                                     capture_output=True, text=True)
            self.record(org + " Gateway unverified fingerprint refused", refused.returncode == 1 and "VALIDATION_FAILED" in refused.stdout)
            other = "B" if org == "A" else "A"
            invalid = command.copy()
            invalid[invalid.index("--public-key-file") + 1] = str(self.state_dir / ("gateway-" + other.lower() + "-public/service-token-ed25519.pub"))
            invalid[invalid.index("--verified-fingerprint") + 1] = self.helper("gateway-" + other.lower(), "gateway-fingerprint")["fingerprint_sha256"]
            refused = subprocess.run(invalid + ["--acknowledge-verified-provenance"], cwd=ROOT, env=env,
                                     capture_output=True, text=True)
            self.record(org + " Gateway replacement refused", refused.returncode == 1 and "CONFLICT" in refused.stdout)
        target = f"/api/v1/sharing/directory/organizations/{self.state['organizations']['B']['org_id']}/encryption-keys/{self.public['B']['kid']}"
        response = a.get(target)
        fields = {"org_id", "publisher_account", "kid", "alg", "modulus_bits", "public_key_pem", "fingerprint_sha256", "not_before"}
        self.record("Only eight public contract fields returned after Besu restart", response.status_code == 200 and set(response.json()) == fields)
        recipient = self.helper("sharing-a", "recipient-key", {"org_id": self.state["organizations"]["B"]["org_id"]})
        self.record("US-021 recipient lookup uses admitted US-020 key", recipient["kid"] == self.public["B"]["kid"]
            and recipient["fingerprint_sha256"] == self.public["B"]["fingerprint"])
        for org, client in (("A", a), ("B", b)):
            self.status(org, False)
            operation = self.state["organizations"][org]["publication_operation"]
            response = client.post(LOCAL_KEY, json={"operation_id": operation}, headers={"Idempotency-Key": operation})
            self.record(org + " inactive cannot replay successful declaration", response.status_code == 403
                and response.json().get("code") == "ORG_NOT_ACTIVE", http_status=response.status_code)
            self.status(org, True)
        self.record("US-005 public sources preserved during additional checks", self.public_hashes() == self.source_hashes)

    def status(self, org, active):
        org_id = self.state["organizations"][org]["org_id"]
        operation = str(uuid.uuid4())
        self.helper("admin-d", "ledger-submit", dict(operation_id=operation,
            body=dict(action="reactivate_org" if active else "suspend_org", org_id=org_id)))
        for _ in range(200):
            task = self.helper("admin-d", "ledger-get", dict(operation_id=operation))
            if task["state"] == "confirmed":
                break
            time.sleep(0.2)
        self.record(org + (" reactivation" if active else " suspension"), task["state"] == "confirmed")
        self.receipt(task["tx_hash"], org + (" reactivation receipt" if active else " suspension receipt"))

    def run(self):
        try:
            self.bootstrap()
            for org in ("A", "B"):
                self.admit(org)
            a, b = self.participant("A"), self.participant("B")
            org_a, org_b = (self.state["organizations"][org]["org_id"] for org in ("A", "B"))
            path_a = f"/api/v1/directory/organizations/{org_a}/encryption-keys"
            path_b = f"/api/v1/directory/organizations/{org_b}/encryption-keys"
            if self.args.supplemental:
                if not self.state.get("published"):
                    raise ValueError("Complete the full journey before supplemental checks")
                self.additional(a, b, path_a, path_b)
                self.completed = True
                return 0
            delegation = self.helper("gateway-a", "delegation", {"cookie": a.cookies.get("__Host-cti_session")})["delegation"]
            # Key-validation tests run before first publication, so they exercise candidate validation, not immutability.
            if not self.state.get("published"):
                cases = [("Malformed RSA refused", {**self.declaration("A"), "public_key_pem": "invalid public PEM"}),
                    ("Unapproved valid RSA refused", {**self.declaration("A"), "public_key_pem": self.public["B"]["pem"], "fingerprint_sha256": self.public["B"]["fingerprint"]}),
                    ("Wrong fingerprint refused", {**self.declaration("A"), "fingerprint_sha256": "0x" + "00" * 32}),
                    ("Wrong algorithm refused", {**self.declaration("A"), "alg": "Ed25519"})]
                for label, data in cases:
                    reply = self.signed("A", "POST", path_a, data, delegation=delegation)
                    self.record(label, reply["status"] == 422, http_status=reply["status"], code=reply["code"])
            for label, target, extra, expected in (
                ("A cannot publish for B", path_b, {"delegation": delegation}, 403),
                ("A cannot impersonate B", path_b, {"delegation": delegation, "claimed_org_id": org_b}, 401),
                ("Missing Gateway delegation refused", path_a, {}, 401)):
                reply = self.signed("A", "POST", target, self.declaration("A"), **extra)
                self.record(label, reply["status"] == expected, http_status=reply["status"], code=reply["code"])
            reader = self.login("gateway-a", "reader")
            response = reader.post(LOCAL_KEY, json={"operation_id": str(uuid.uuid4())})
            self.record("Reader cannot declare", response.status_code == 403, http_status=response.status_code)
            entries = {}
            for org, client in (("A", a), ("B", b)):
                operation = self.state["organizations"][org].setdefault("publication_operation", str(uuid.uuid4()))
                self.save()
                def publish(_):
                    return client.post(LOCAL_KEY, json={"operation_id": operation}, headers={"Idempotency-Key": operation})
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    replies = list(pool.map(publish, range(4)))
                self.record(org + " authenticated concurrent publication", all(r.status_code == 201 for r in replies)
                    and len({r.content for r in replies}) == 1, http_statuses=[r.status_code for r in replies])
                entries[org] = replies[0].json()
            self.state["published"] = True
            self.save()
            target = f"/api/v1/sharing/directory/organizations/{org_b}/encryption-keys/{self.public['B']['kid']}"
            self.record("A reads B immutable RSA key", a.get(target).json() == entries["B"])
            self.record("Unknown kid refused", a.get(target + "-unknown").status_code == 404)
            other = str(uuid.uuid4())
            replacement = b.post(LOCAL_KEY, json={"operation_id": other}, headers={"Idempotency-Key": other})
            self.record("Implicit replacement refused", replacement.status_code == 409, http_status=replacement.status_code)
            signed_target = path_b + "/" + self.public["B"]["kid"]
            first = self.signed("A", "GET", signed_target)
            replay = self.signed("A", "GET", signed_target, nonce=first["nonce"], date=first["date"])
            self.record("Signed request replay refused", replay["status"] == 401 and replay["code"] == "REPLAY_DETECTED", code=replay["code"])
            for org in ("A", "B"):
                self.status(org, False)
                response = a.get(target)
                self.record(org + " inactive blocks interorganization read", response.status_code == 403 and response.json()["code"] == "ORG_NOT_ACTIVE",
                            http_status=response.status_code, code=response.json()["code"])
                self.status(org, True)
            # Restart every application component. Preserve files, cookies, keys, operations and actual chain state.
            names = list(self.processes)
            for name in reversed(names):
                self.stop(name)
            for name in names:
                service = self.state["configs"][name]["service"]
                health = {"admin": "/internal/admin/health", "blockchain": "/internal/chain/health",
                          "gateway": "/internal/gateway/health", "sharing": "/internal/sharing/health"}[service]
                self.start(name, health)
            self.record("Restart preserves sessions and directory", a.get(target).json() == entries["B"])
            repeated = self.signed("A", "GET", signed_target, nonce=first["nonce"])
            self.record("Restart preserves nonce reservation", repeated["code"] == "REPLAY_DETECTED", code=repeated["code"])
            operation = self.state["organizations"]["B"]["publication_operation"]
            response = b.post(LOCAL_KEY, json={"operation_id": operation}, headers={"Idempotency-Key": operation})
            self.record("Restart preserves idempotent result", response.status_code == 201 and response.json() == entries["B"]
                        and response.headers.get("idempotency-replayed") == "true")
            self.record("US-005 manifests public keys and kid unchanged", self.public_hashes() == self.source_hashes)
            self.completed = True
            return 0
        finally:
            # Leave only the two acceptance identities active, including after an interrupted refusal test.
            if "admin-d" in self.processes and "blockchain-d" in self.processes:
                for org, record in self.state["organizations"].items():
                    if record.get("org_id"):
                        try:
                            account, status = self.registry.functions.getOrganization(bytes.fromhex(record["org_id"][2:])).call()
                            if status == 2 and account.lower() == self.public[org]["account"].lower():
                                self.status(org, True)
                        except Exception:
                            self.completed = False
            for name in list(self.processes):
                self.stop(name)
            for client in self.clients:
                client.close()
            report = dict(date=datetime.now(timezone.utc).isoformat(), real_besu=True, mock_used=False, completed=self.completed,
                chain=self.manifest["chain"], contracts={name: {k: entry[k] for k in ("address", "runtime_code_hash", "mock")}
                    for name, entry in self.manifest["contracts"].items()},
                checks=self.results, transactions=self.transactions,
                organizations={org: dict(org_id=record.get("org_id"), publisher_account=self.public[org]["account"],
                    kid=self.public[org]["kid"], fingerprint_sha256=self.public[org]["fingerprint"])
                    for org, record in self.state["organizations"].items()},
                passed=sum(result["ok"] for result in self.results), total=len(self.results))
            Path(self.args.report).write_text(json.dumps(report, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rpc", default="http://127.0.0.1:8545")
    parser.add_argument("--gateway-d-data-dir", help="Reuse an existing Gateway D data directory without replacing its keys")
    parser.add_argument("--supplemental", action="store_true", help="Run additional refusals against the same persisted admissions and keys")
    for name in ("manifest", "secrets-dir", "state-dir", "report"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        return Acceptance(args).run()
    except Exception as error:
        print(f"Acceptance stopped: {type(error).__name__}. Operator state preserved; no secret output.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
