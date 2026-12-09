from contextlib import contextmanager
import concurrent.futures
from dataclasses import replace
import json
import multiprocessing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from eth_utils import keccak
import httpx
from web3.exceptions import ContractCustomError
from ztc_auth import ProblemError
from ztc_chain import compat

from app.directory.adapters import BesuOrganizationRegistry, HttpAdmissionSource
from support import A, B, D, ROOT, Lab, approved_document
from tls_support import certificates, directory_process, https_application


class TransportAndAdapterTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="directory-adapters-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.lab = Lab(self.directory)

    def refused(self, code, call):
        with self.assertRaises(ProblemError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_real_https_listener_and_certificate_validation(self):
        certs = certificates(self.directory)
        context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
        with https_application(self.lab.app, certs) as url:
            with httpx.Client(base_url=url, verify=context, trust_env=False) as client:
                first = self.lab.publish(client)
                self.assertEqual(first.status_code, 201, first.text)
                self.assertEqual(self.lab.read(client).json(), first.json())
            with httpx.Client(verify=ssl.create_default_context(), trust_env=False) as untrusted:
                with self.assertRaises(httpx.TransportError):
                    untrusted.get(url + "/internal/admin/health")
            with httpx.Client(trust_env=False) as plaintext:
                with self.assertRaises(httpx.TransportError):
                    plaintext.get(url.replace("https:", "http:") + "/internal/admin/health")
        with https_application(self.lab.application(), certs) as url:
            with httpx.Client(base_url=url, verify=context, trust_env=False) as client:
                self.assertEqual(self.lab.publish(client).json(), first.json())
                self.assertEqual(self.lab.read(client).json(), first.json())

    def test_two_process_https_concurrency_and_restart(self):
        certs = certificates(self.directory)
        context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
        ctx = multiprocessing.get_context("spawn")
        approvals = {org: approved_document(self.lab, org) for org in self.lab.admissions.records}
        registered = {org: (record.publisher_account, record.active) for org, record in self.lab.registry.records.items()}
        workers = []

        def start():
            queue, stop = ctx.Queue(), ctx.Event()
            process = ctx.Process(target=directory_process, args=(self.lab.settings, approvals, registered,
                str(certs), self.lab.now, queue, stop))
            process.start()
            workers.append((process, stop, queue))
            return queue.get(timeout=30)

        def stop_all():
            for process, stop, queue in workers:
                stop.set()
                process.join(timeout=8)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
                queue.close()
            workers.clear()

        try:
            urls = [start(), start()]
            path = f"/api/v1/directory/organizations/{B}/encryption-keys"
            body = json.dumps(self.lab.fixture).encode()
            headers = [self.lab.headers("POST", path, body) for _ in range(8)]
            for item in headers:
                item["Idempotency-Key"] = self.lab.fixture["operation_id"]
            barrier = threading.Barrier(8)
            def submit(index):
                with httpx.Client(base_url=urls[index % 2], verify=context, trust_env=False) as client:
                    barrier.wait(timeout=10)
                    return client.post(path, content=body, headers=headers[index])
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                responses = list(pool.map(submit, range(8)))
            self.assertEqual([r.status_code for r in responses], [201] * 8, [r.text for r in responses])
            self.assertEqual(len({r.content for r in responses}), 1)
            stop_all()
            url = start()
            with httpx.Client(base_url=url, verify=context, trust_env=False) as client:
                replay = client.post(path, content=body, headers=headers[0])
                self.assertEqual((replay.status_code, replay.json()["code"]), (401, "REPLAY_DETECTED"))
                self.assertEqual(self.lab.publish(client).json(), responses[0].json())
                self.assertEqual(self.lab.read(client).json(), responses[0].json())
        finally:
            stop_all()

    @contextmanager
    def admission_server(self):
        certs = certificates(self.directory)
        state = {"body": approved_document(self.lab), "status": 200, "requests": 0}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                state["requests"] += 1
                body = json.dumps(state["body"]).encode()
                self.send_response(state["status"])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(certs / "server.pem"), str(certs / "server.key"))
        context.load_verify_locations(cafile=str(certs / "ca.pem"))
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        settings = replace(self.lab.settings, admission_url=f"https://127.0.0.1:{server.server_port}",
                           admission_ca=certs / "ca.pem", admission_cert=certs / "client.pem", admission_key=certs / "client.key")
        try:
            yield settings, state
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def test_production_admission_adapter_over_real_mutual_tls(self):
        with self.admission_server() as (settings, state):
            source = HttpAdmissionSource(settings)
            result = source.resolve(B)
            self.assertEqual(result.publisher_account, self.lab.admissions.records[B].publisher_account)
            self.assertEqual(result.org_id, B)
            # TLS admission results drive the real directory, not a production fake.
            from app.main import create_app
            app = create_app(settings, admissions=source, registry=self.lab.registry, clock=lambda: self.lab.now)
            with self.lab.client(app) as client:
                response = self.lab.publish(client)
                self.assertEqual(response.status_code, 201, response.text)
            context = ssl.create_default_context(cafile=str(settings.admission_ca))
            with httpx.Client(verify=context, trust_env=False) as no_client_certificate:
                with self.assertRaises(httpx.TransportError):
                    no_client_certificate.get(settings.admission_url + "/internal/admin/admissions/" + B + "/approved-key")
            state["status"] = 404
            self.assertIsNone(source.resolve(B))

    def test_admission_errors_bad_documents_and_redirects_fail_closed(self):
        with self.admission_server() as (settings, state):
            source = HttpAdmissionSource(settings)
            for status in (302, 401, 500):
                state["status"] = status
                self.refused("INTERNAL", lambda: source.resolve(B))
            state["status"] = 200
            original = approved_document(self.lab)
            for bad in [[], {}, dict(original, decision="pending"), dict(original, org_id=A),
                        dict(original, publisher_account="0x" + "0" * 40),
                        dict(original, request_signing_keys=[]), dict(original, gateway_service_token_public_key="invalid"),
                        dict(original, approved_encryption_public_key_pem="invalid")]:
                state["body"] = bad
                self.refused("INTERNAL", lambda: source.resolve(B))
            state["body"] = {"unexpected": "x" * 65537}
            self.refused("INTERNAL", lambda: source.resolve(B))
            missing_certificate = replace(settings, admission_key=self.directory / "absent.key")
            self.refused("INTERNAL", lambda: HttpAdmissionSource(missing_certificate).resolve(B))

    def registry_fixture(self):
        manifest = json.loads((ROOT / "Docs/contracts/v1/examples/valid/deployment-manifest.json").read_text())
        code = b"compiled-runtime-test"
        for entry in manifest["contracts"].values():
            entry["runtime_code_hash"] = compat.code_hash(code)
        path = self.directory / "manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        account = self.lab.registry.records[B].publisher_account
        class Call:
            def call(self):
                if chain.revert:
                    raise chain.revert
                return account, chain.status
        class Functions:
            def getOrganization(self, org):
                return Call()
        class Chain:
            eth = None
            chain_id = manifest["chain"]["chain_id"]
            genesis = manifest["chain"]["genesis_hash"]
            runtime = code
            status, revert = 1, None
            def get_block(self, number):
                return {"hash": self.genesis}
            def get_code(self, address):
                return self.runtime
            def contract(self, **kwargs):
                class Contract:
                    functions = Functions()
                return Contract()
        chain = Chain()
        chain.eth = chain
        settings = replace(self.lab.settings, rpc_url="http://127.0.0.1:8545", manifest_file=path,
                           chain_id=manifest["chain"]["chain_id"])
        return settings, chain, manifest

    def test_real_registry_adapter_verifies_manifest_chain_code_and_active_status(self):
        settings, chain, _ = self.registry_fixture()
        with patch("app.directory.adapters.compat.connect", return_value=chain):
            adapter = BesuOrganizationRegistry(settings)
            self.assertTrue(adapter.resolve(B).active)
            chain.status = 2
            self.assertFalse(adapter.resolve(B).active)
            chain.chain_id = 1
            self.refused("CHAIN_UNREACHABLE", lambda: adapter.resolve(B))

    def test_registry_wrong_genesis_code_unknown_and_unavailable(self):
        settings, chain, manifest = self.registry_fixture()
        with patch("app.directory.adapters.compat.connect", return_value=chain):
            adapter = BesuOrganizationRegistry(settings)
            chain.genesis = "0x" + "f" * 64
            self.refused("CHAIN_UNREACHABLE", lambda: adapter.resolve(B))
            chain.genesis = manifest["chain"]["genesis_hash"]
            chain.runtime = b""
            self.refused("CHAIN_UNREACHABLE", lambda: adapter.resolve(B))
            chain.runtime = b"compiled-runtime-test"
            chain.revert = ContractCustomError(data="0x" + keccak(text="OrganizationNotFound(bytes32)")[:4].hex() + B[2:])
            self.assertIsNone(adapter.resolve(B))
            chain.revert = RuntimeError("do not disclose RPC internals")
            self.refused("CHAIN_UNREACHABLE", lambda: adapter.resolve(B))
        self.refused("CHAIN_UNREACHABLE", lambda: BesuOrganizationRegistry(self.lab.settings).resolve(B))
