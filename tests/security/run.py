"""US-051: repeatable security acceptance against real HTTPS API processes.

All identities, keys and storage are disposable. Registry/directory state is simulated;
this is not acceptance on the operator's Besu/MISP deployment. No ASGI mock transport.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
for folder in ("libs/ztc_auth", "tools/contracts"):
    sys.path.insert(0, str(ROOT / folder))
import httpx
from cryptography.hazmat.primitives import serialization
from ztc_auth.exchange import sign_headers

spec = importlib.util.spec_from_file_location("recipe_tls", ROOT / "scripts/recipe_tls.py")
tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)

# Public fixture identifiers, identical to the existing producer acceptance corpus.
A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
B = "0x" + "b" * 64
C = "0x" + "c" * 64
PUB = "0x" + "12" * 32
PACKAGE = f"/exchange/v1/publications/{PUB}/versions/1/package"
ENVELOPE = PACKAGE.rsplit("/", 1)[0] + "/key-envelope"


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(path)


def certificate_rejected(error):
    """A network outage is not evidence that certificate verification worked."""
    current, seen = error, set()
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


class Lab:
    def __init__(self, root):
        self.root, self.processes, self.clients, self.checks, self.responses = root, [], [], [], []
        tls.private_directory(root)
        self.password = secrets.token_urlsafe(32)
        self.canary = "us051-private-intelligence-" + secrets.token_hex(16)
        self.sensitive = [self.password.encode(), self.canary.encode()]
        tls.provision(root / "tls", secrets.token_bytes(32))
        self.context = ssl.create_default_context(cafile=str(root / "tls/trust/ca.pem"))
        self.ca = root / "tls"
        self.private = root / "fixtures"
        tls.private_directory(self.private)
        self.state = {"recipients": [B], "statuses": {A: "active", B: "active", C: "active"},
                      "publication_status": "active", "down": False}
        self.state_file = root / "registry.json"
        save(self.state_file, self.state)
        self.gateway_port, self.sharing_port, self.foreign_port = port(), port(), port()
        self.base_env = os.environ.copy()
        for name in list(self.base_env):
            if name.startswith(("ORG_", "DIRECTORY_", "ADMISSION_", "GATEWAY_", "ENCRYPTION_", "REQUEST_",
                                "CHAIN_", "TX_", "GOVERNANCE_", "MISP_", "SERVICE_TOKEN_", "ZTC_")) or name.upper() in (
                                    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                self.base_env.pop(name, None)
        self.base_env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1",
            PYTHONPATH=os.pathsep.join(str(ROOT / p) for p in ("libs/ztc_auth", "tools/contracts")),
            ZTC_ROLE_MATRIX_FILE=str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"),
            ZTC_CONTRACT_SCHEMAS_DIR=str(ROOT / "Docs/contracts/v1/schemas"))

    def config(self, service, number, org=A, slug="org-a", ca=None):
        ca = ca or self.ca
        env = {"ORG_ID": org, "ORG_SLUG": slug, "ORG_KIND": "participant", "APP_ENV": "security-test",
               "DATA_DIR": str(self.root / f"{service}-{slug}"), "PUBLICATION_RECOVERY_INTERVAL": "0",
               "SHARING_CALLER_PUBLIC_DIR": str(self.root / "sharing-callers"),
               "SERVICE_TOKEN_PUBLIC_DIR": str(self.root / f"pub-{slug}"),
               "GATEWAY_PUBLIC_KEY_FILE": str(self.root / f"pub-{slug}" / "service-token-ed25519.pub"),
               "SHARING_URL": f"https://localhost:{self.sharing_port}",
               "ADMIN_CA_FILE": str(self.ca / "trust/ca.pem")}
        return dict(service=service, port=number, env=env, password=self.password, canary=self.canary,
                    private=str(self.private), state=str(self.state_file),
                    cert=str(ca / "servers/edge/cert.pem"), key=str(ca / "servers/edge/key.pem"))

    def client(self, context=None):
        client = httpx.Client(verify=context or self.context, trust_env=False, follow_redirects=False, timeout=5)
        self.clients.append(client)
        return client

    def start(self, config, tcp_only=False):
        config_file = self.root / f"config-{len(self.processes)}.json"
        save(config_file, config)
        log_path = self.root / f"service-{len(self.processes)}.log"
        log = log_path.open("wb")
        env = {**self.base_env, "DATA_DIR": config["env"]["DATA_DIR"]}
        process = subprocess.Popen([sys.executable, "-B", str(Path(__file__).with_name("worker.py")), str(config_file)],
                                   env=env, stdout=log, stderr=log, cwd=ROOT)
        self.processes.append((process, log, log_path))
        base = f"https://localhost:{config['port']}"
        health = f"/internal/{config['service']}/health"
        with httpx.Client(verify=self.context, trust_env=False, timeout=0.5) as client:
            for _ in range(240):
                if process.poll() is not None:
                    raise RuntimeError("Service stopped before readiness")
                try:
                    if tcp_only:
                        with socket.create_connection(("127.0.0.1", config["port"]), timeout=0.2):
                            return process
                    elif client.get(base + health).status_code == 200:
                        return process
                except (httpx.HTTPError, OSError):
                    pass
                time.sleep(0.05)
        raise RuntimeError("Service readiness timeout")

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def close(self):
        for client in self.clients:
            client.close()
        for process, log, _ in reversed(self.processes):
            self.stop(process)
            log.close()

    def check(self, name, response, status, code=None, denial=True):
        self.checks.append(dict(scenario=name, expected_status=status, observed_status=response.status_code,
                                expected_code=code, passed=False))
        accepted = status if isinstance(status, (list, tuple)) else [status]
        if response.status_code not in accepted:
            raise AssertionError(f"{name}: unexpected HTTP status {response.status_code}")
        if code is not None and response.json().get("code") != code:
            raise AssertionError(f"{name}: unexpected problem code")
        if denial:
            self.responses.append(response.content)
        self.checks[-1]["passed"] = True

    def signed(self, org=B, target=PACKAGE):
        key = serialization.load_pem_private_key((self.private / (org + ".pem")).read_bytes(), password=None)
        return sign_headers(key, chain_id=20261, org_id=org, kid=f"{org[2]}-sig-2026",
                            recipient_org_id=A, method="GET", target=target)

    def condition(self, name, condition):
        self.checks.append(dict(scenario=name, expected=True, observed=bool(condition), passed=bool(condition)))
        if not condition:
            raise AssertionError(name)

    def run(self):
        self.start(self.config("gateway", self.gateway_port))
        producer_config = self.config("sharing", self.sharing_port)
        producer = self.start(producer_config)
        self.start(self.config("gateway", self.foreign_port, C, "org-c"))
        gateway = f"https://localhost:{self.gateway_port}"
        exchange = f"https://localhost:{self.sharing_port}"
        anonymous, reader, admin = self.client(), self.client(), self.client()
        auth = "/api/v1/auth"
        self.check("anonymous-session", anonymous.get(gateway + auth + "/session"), 401)
        for client, role in ((reader, "reader"), (admin, "org_admin")):
            login = client.post(gateway + auth + "/login", json={"username": role, "password": self.password})
            self.check(f"login-{role}", login, 204, denial=False)
            cookie = login.headers.get("set-cookie", "").lower()
            self.condition(f"secure-cookie-{role}", all(flag in cookie for flag in (
                "; secure", "; httponly", "; samesite=strict", "; path=/")))
            self.sensitive.append(client.cookies.get("__Host-cti_session").encode())
        self.check("reader-users-forbidden", reader.get(gateway + auth + "/users"), 403, "ROLE_FORBIDDEN")
        self.check("reader-audit-role-forbidden", reader.get(gateway + auth + "/audit"), 403, "ROLE_FORBIDDEN")
        self.check("admin-users-allowed", admin.get(gateway + auth + "/users"), 200, denial=False)
        self.check("reader-write-forbidden", reader.post(gateway + "/api/v1/sharing/receptions", json={
            "publication_id": PUB, "version": 1}), 403, "ROLE_FORBIDDEN")
        cookie = reader.cookies.get("__Host-cti_session")
        header, payload, signature = cookie.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims.update(org_id=C, role="org_admin")
        mutated = header + "." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + "." + signature
        self.check("forged-org-and-role", anonymous.get(gateway + auth + "/users", headers={
            "Cookie": "__Host-cti_session=" + mutated}), 401)
        self.check("cross-organization-session", anonymous.get(f"https://localhost:{self.foreign_port}" + auth + "/session",
            headers={"Cookie": "__Host-cti_session=" + cookie}), 401)
        self.check("logout", reader.post(gateway + auth + "/logout"), 204, denial=False)
        self.check("revoked-session-replay", anonymous.get(gateway + auth + "/session", headers={
            "Cookie": "__Host-cti_session=" + cookie}), 401)

        self.check("unsigned-exchange", anonymous.get(exchange + PACKAGE), 401)
        first_headers = self.signed()
        allowed = anonymous.get(exchange + PACKAGE, headers=first_headers)
        self.check("recipient-B-positive-control", allowed, 200, denial=False)
        blob = allowed.content
        env_response = anonymous.get(exchange + ENVELOPE, headers=self.signed(target=ENVELOPE))
        self.check("recipient-envelope", env_response, 200, denial=False)
        self.check("request-replay", anonymous.get(exchange + PACKAGE, headers=first_headers), 401, "REPLAY_DETECTED")
        self.check("signed-target-mutated", anonymous.get(exchange + ENVELOPE, headers=self.signed()), 401, "SIGNATURE_INVALID")
        self.check("signed-org-mutated", anonymous.get(exchange + PACKAGE, headers={
            **self.signed(), "CTI-Share-Org": C}), 401, "SIGNATURE_INVALID")
        self.check("signed-body-mutated", anonymous.request("GET", exchange + PACKAGE,
            headers=self.signed(), content=b"altered-body"), 401, "SIGNATURE_INVALID")
        self.check("recipient-C-excluded", anonymous.get(exchange + PACKAGE, headers=self.signed(C)), 403, "ACCESS_DENIED")
        self.check("recipient-C-envelope-excluded", anonymous.get(exchange + ENVELOPE,
            headers=self.signed(C, ENVELOPE)), 403, "ACCESS_DENIED")

        # A receiver can open a previously authorized copy; revocation cannot erase that copy.
        sys.path.insert(0, str(ROOT / "services/sharing"))
        from app import envelopes, packets
        recipient_key = serialization.load_pem_private_key((self.private / "recipient.pem").read_bytes(), password=None)
        entry = env_response.json()
        ring = envelopes.KeyRing(B, {entry["kid"]: recipient_key})
        content_key = ring.unwrap(envelopes.Envelope.from_manifest_entry(entry, publication_id=PUB, version=1))
        def open_old():
            return packets.open_packet(blob, content_key, packets.PacketContext(PUB, 1, A),
                                       expected_sha256="0x" + hashlib.sha256(blob).hexdigest())
        self.condition("authorized-copy-decrypts", open_old()["content"]["Event"]["info"] == self.canary)
        self.state["recipients"] = []
        save(self.state_file, self.state)
        self.check("revoked-recipient-fresh-request", anonymous.get(exchange + PACKAGE, headers=self.signed()), 403, "ACCESS_DENIED")
        self.condition("existing-copy-survives-revocation", open_old()["content"]["Event"]["info"] == self.canary)
        self.state["recipients"] = [B]
        self.state["statuses"][B] = "suspended"
        save(self.state_file, self.state)
        self.check("suspended-recipient", anonymous.get(exchange + PACKAGE, headers=self.signed()), 403, "ORG_NOT_ACTIVE")
        self.state["statuses"][B] = "active"
        self.state["publication_status"] = "withdrawn"
        save(self.state_file, self.state)
        self.check("withdrawn-publication", anonymous.get(exchange + PACKAGE, headers=self.signed()), 410, "PACKAGE_UNAVAILABLE")
        self.state["publication_status"] = "active"
        self.state["down"] = True
        save(self.state_file, self.state)
        self.check("unavailable-registry-fails-closed", anonymous.get(exchange + PACKAGE, headers=self.signed()), 503, "CHAIN_UNREACHABLE")
        self.state["down"] = False
        save(self.state_file, self.state)

        # Nonce state persists across a real process restart (same private volume, same keys).
        self.stop(producer)
        self.start(producer_config)
        self.check("replay-after-restart", anonymous.get(exchange + PACKAGE, headers=first_headers), 401, "REPLAY_DETECTED")
        self.check("fresh-after-restart", anonymous.get(exchange + PACKAGE, headers=self.signed()), 200, denial=False)
        for target in (f"/data/packets/{PUB}/1/packet.cti1", f"/packets/{PUB}/1", "/internal/sharing/packets"):
            response = anonymous.get(exchange + target)
            if response.status_code not in (401, 404):
                raise AssertionError("Direct storage URL became accessible")
            self.check("storage-route-" + str(len(self.checks)), response, [401, 404])
        self.check("revoked-reader-audit-forbidden", admin.get(gateway + auth + "/audit", headers={
            "Cookie": "__Host-cti_session=" + cookie}), 401)
        audit = admin.get(gateway + auth + "/audit")
        self.check("admin-audit-positive-control", audit, 200, denial=False)
        self.responses.append(audit.content)
        with httpx.Client(verify=True, trust_env=False, timeout=3) as no_ca:
            try:
                no_ca.get(exchange + "/internal/sharing/health")
            except httpx.ConnectError as error:
                if not certificate_rejected(error):
                    raise AssertionError("Network failure is not an untrusted certificate rejection") from None
                self.checks.append(dict(scenario="untrusted-TLS-certificate", expected="TLS rejection", observed="TLS rejection", passed=True))
            else:
                raise AssertionError("Untrusted certificate accepted")
        tls.provision(self.root / "expired", secrets.token_bytes(32),
                      now=datetime.now(timezone.utc) - timedelta(days=100))
        expired_port = port()
        expired = self.config("gateway", expired_port, C, "org-expired", ca=self.root / "expired")
        self.start(expired, tcp_only=True)
        with httpx.Client(verify=ssl.create_default_context(cafile=str(self.root / "expired/trust/ca.pem")),
                          trust_env=False, timeout=3) as expired_client:
            try:
                expired_client.get(f"https://localhost:{expired_port}/internal/gateway/health")
            except httpx.ConnectError as error:
                if not certificate_rejected(error):
                    raise AssertionError("Network failure is not an expired certificate rejection") from None
                self.checks.append(dict(scenario="expired-TLS-certificate", expected="TLS rejection", observed="TLS rejection", passed=True))
            else:
                raise AssertionError("Expired certificate accepted")

    def sanitized(self):
        for key in self.root.rglob("*"):
            if not key.is_file() or key.suffix not in (".pem", ".key"):
                continue
            raw = key.read_bytes()
            if b"PRIVATE KEY" in raw or key.suffix == ".key":
                self.sensitive.append(raw)
                self.sensitive.append(base64.b64encode(raw))
                self.sensitive.extend(line for line in raw.splitlines() if len(line) >= 32 and not line.startswith(b"---"))
        observations = self.responses + [p.read_bytes() for _, _, p in self.processes]
        if any(secret in observation for secret in self.sensitive for observation in observations):
            raise AssertionError("Sensitive material found in denial response or service log")
        self.checks.append(dict(scenario="denial-response-and-log-secrecy", expected="no sensitive material",
                                observed="no sensitive material", passed=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=Path("reports/us051-api-security.json"))
    args = parser.parse_args()
    revision = os.environ.get("ZTC_SECURITY_REVISION")
    if not revision:
        revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", revision):
        parser.error("A full Git commit hash is required in ZTC_SECURITY_REVISION")
    report = dict(story="US-051", revision=revision, generated_at=datetime.now(timezone.utc).isoformat(),
        topology={"apis": "real HTTPS Gateway and Sharing subprocesses on loopback",
                  "registry": "simulated operator-controlled state", "directory": "simulated entries with real keys",
                  "misp": "not exercised", "real_besu": False}, checks=[], passed=False)
    report["source_sha256"] = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in (
        "services/gateway/app/main.py", "services/sharing/app/main.py", "libs/ztc_auth/ztc_auth/exchange.py",
        "Docs/contracts/v1/role-matrix.v1.json", "tests/security/run.py", "tests/security/worker.py")}
    with tempfile.TemporaryDirectory(prefix="ztc-us051-", ignore_cleanup_errors=True) as temporary:
        lab = Lab(Path(temporary))
        try:
            lab.run()
            lab.close()
            lab.sanitized()
            report["passed"] = True
        except Exception as error:
            report["failure_type"] = type(error).__name__
            print("US-051 failed; inspect the last completed scenario in the sanitized report.", file=sys.stderr)
            if lab.checks:
                print("Last scenario: " + lab.checks[-1]["scenario"], file=sys.stderr)
        finally:
            lab.close()
            report["checks"] = lab.checks
    # Windows antivirus may briefly hold a closed SQLite file after process exit.
    cleanup = Path(temporary).resolve()
    if cleanup.parent != Path(tempfile.gettempdir()).resolve() or not cleanup.name.startswith("ztc-us051-"):
        raise RuntimeError("Unexpected cleanup path")
    for _ in range(30):
        if not cleanup.exists():
            break
        try:
            shutil.rmtree(cleanup)
        except PermissionError:
            time.sleep(0.1)
    report["cleanup_complete"] = not cleanup.exists()
    if not report["cleanup_complete"]:
        report["passed"] = False
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"US-051: {len(report['checks'])} checks; passed={report['passed']}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
