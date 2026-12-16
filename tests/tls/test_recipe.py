"""US-048 : vrais handshakes TLS et frontières des configurations fusionnées."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from support import ROOT, render

spec = importlib.util.spec_from_file_location("recipe_tls", ROOT / "scripts/recipe_tls.py")
tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)


@contextmanager
def https_server(directory):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"trusted")
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / "servers/edge/cert.pem", directory / "servers/edge/key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="ztc-certificates-")
        cls.directory = Path(cls.temporary.name) / "valid"
        cls.expired = Path(cls.temporary.name) / "expired"
        cls.password = os.urandom(32)
        tls.provision(cls.directory, cls.password)
        tls.provision(cls.expired, cls.password, now=datetime.now(timezone.utc) - timedelta(days=100))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_explicit_trust_accepts_real_https_and_system_trust_refuses_it(self):
        with https_server(self.directory) as port:
            url = f"https://localhost:{port}/"
            context = ssl.create_default_context(cafile=str(self.directory / "trust/ca.pem"))
            with urllib.request.urlopen(url, context=context, timeout=2) as response:
                self.assertEqual(response.read(), b"trusted")
            with self.assertRaises(urllib.error.URLError):
                urllib.request.urlopen(url, context=ssl.create_default_context(), timeout=2)

    def test_expired_certificate_and_wrong_hostname_fail(self):
        for directory, host in ((self.expired, "localhost"), (self.directory, "wrong.localhost")):
            with self.subTest(host=host, expired=directory == self.expired), https_server(directory) as port:
                context = ssl.create_default_context(cafile=str(directory / "trust/ca.pem"))
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        context.wrap_socket(raw, server_hostname=host)

    def test_ca_is_encrypted_and_has_no_server_auth_or_private_material_in_trust(self):
        key = (self.directory / "authority/ca.key.pem").read_bytes()
        self.assertIn(b"ENCRYPTED PRIVATE KEY", key)
        with self.assertRaises(TypeError):
            serialization.load_pem_private_key(key, password=None)
        self.assertEqual([p.name for p in (self.directory / "trust").iterdir()], ["ca.pem"])
        ca = x509.load_pem_x509_certificate((self.directory / "trust/ca.pem").read_bytes())
        self.assertEqual(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length, 0)
        if os.name != "nt":
            self.assertEqual((self.directory.stat().st_mode & 0o777), 0o700)
            self.assertEqual(((self.directory / "authority").stat().st_mode & 0o777), 0o700)
            self.assertEqual(((self.directory / "servers/edge/key.pem").stat().st_mode & 0o777), 0o600)
            self.assertEqual(((self.directory / "trust").stat().st_mode & 0o777), 0o755)

    def test_renewal_keeps_trust_and_keys_and_refuses_wrong_password_or_missing_key(self):
        directory = Path(self.temporary.name) / "renew"
        tls.provision(directory, self.password)
        ca = (directory / "trust/ca.pem").read_bytes()
        key = (directory / "servers/edge/key.pem").read_bytes()
        cert = (directory / "servers/edge/cert.pem").read_bytes()
        with self.assertRaises(ValueError):
            tls.provision(directory, os.urandom(32), renew=True)
        self.assertEqual((directory / "servers/edge/cert.pem").read_bytes(), cert)
        self.assertEqual(tls.provision(directory, self.password, renew=True), 3)
        self.assertEqual((directory / "trust/ca.pem").read_bytes(), ca)
        self.assertEqual((directory / "servers/edge/key.pem").read_bytes(), key)
        self.assertNotEqual((directory / "servers/edge/cert.pem").read_bytes(), cert)
        cert = (directory / "servers/edge/cert.pem").read_bytes()
        with self.assertRaises(ValueError):
            tls.provision(directory, self.password, renew=True, now=datetime.now(timezone.utc) + timedelta(days=650))
        self.assertEqual((directory / "servers/edge/cert.pem").read_bytes(), cert)
        (directory / "servers/misp-b/key.pem").unlink()
        cert = (directory / "servers/edge/cert.pem").read_bytes()
        with self.assertRaises(FileNotFoundError):
            tls.provision(directory, self.password, renew=True)
        self.assertEqual((directory / "servers/edge/cert.pem").read_bytes(), cert)
        with self.assertRaises(FileExistsError):
            tls.provision(directory, self.password)


@unittest.skipUnless(shutil.which("docker"), "Docker Compose CLI requis")
class NetworkContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = render()
        cls.besu = render("besu")
        cls.misp = [render("misp", side) for side in ("a", "b")]

    def test_only_https_is_published_including_optional_services(self):
        published = [(name, port["target"], port["published"], port["host_ip"])
                     for name, service in self.app["services"].items() for port in service.get("ports", [])]
        self.assertEqual(published, [("gateway", 8445, "8445", "127.0.0.1")])
        for config in [self.besu, *self.misp]:
            self.assertFalse(any(s.get("ports") for s in config["services"].values()))

    def test_user_edge_cannot_join_org_data_misp_or_rpc_networks(self):
        edge = self.app["services"]["gateway"]["networks"]
        self.assertEqual(set(edge), {"frontend", "api-a", "api-b", "api-d", "exchange-a", "exchange-b"})
        for name, network in self.app["networks"].items():
            if name != "frontend":
                self.assertTrue(network.get("internal"), name)
        self.assertEqual(self.app["services"]["web"]["network_mode"], "none")
        for side in ("a", "b"):
            for kind, caller in (("misp", "cti"), ("rpc", "blockchain")):
                members = {name for name, s in self.app["services"].items()
                           if f"{kind}-{side}" in s.get("networks", {})}
                self.assertEqual(members, {f"{caller}-org-{side}"})
        for side, config in zip(("a", "b"), self.misp):
            members = {name for name, s in config["services"].items() if "api" in s.get("networks", {})}
            self.assertEqual(members, {"misp-nginx"})
            self.assertTrue(config["networks"]["default"]["internal"])
            nginx = config["services"]["misp-nginx"]
            self.assertEqual(nginx["environment"]["BASE_URL"], f"https://misp-{side}:8443")
            self.assertEqual(config["services"]["misp-core"]["environment"]["BASE_URL"], f"https://misp-{side}:8443")
            certs = [v for v in nginx["volumes"] if v["target"] == "/etc/nginx/certs"]
            self.assertEqual(len(certs), 1)
            self.assertTrue(certs[0]["read_only"])
            self.assertTrue(certs[0]["source"].replace("\\", "/").endswith(f"/servers/misp-{side}"))
        self.assertTrue(self.besu["networks"]["besu-net"]["internal"])

    def test_trust_is_explicit_and_ca_private_key_is_never_mounted(self):
        for side in ("a", "b"):
            sharing = self.app["services"][f"sharing-org-{side}"]
            self.assertEqual(sharing["environment"]["EXCHANGE_CA_FILE"], "/run/ztc/recipe-ca/ca.pem")
            cti = self.app["services"][f"cti-org-{side}"]
            self.assertEqual(cti["environment"]["MISP_TLS_VERIFY"], "true")
            self.assertEqual(cti["environment"]["MISP_CA_BUNDLE_FILE"], "/run/ztc/recipe-ca/ca.pem")
        for config in [self.app, *self.misp]:
            for service in config["services"].values():
                for volume in service.get("volumes", []):
                    self.assertNotIn("authority", volume.get("source", ""))
        admin_health = str(self.app["services"]["admin-org-d"]["healthcheck"])
        self.assertIn("create_default_context", admin_health)
        self.assertNotIn("unverified", admin_health)


if __name__ == "__main__":
    unittest.main()
