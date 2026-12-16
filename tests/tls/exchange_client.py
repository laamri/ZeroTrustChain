"""Vrai ExchangeClient : sockets TLS, aucun transport mocké, réseau Docker none.

Exécuté dans l'image Sharing par run_live.py ; recipe_tls.py est monté depuis scripts/.
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import recipe_tls

from app.receptions import ExchangeClient, RequestSigner
from ztc_auth import ProblemError

SENDER = "0x" + "11" * 32
PRODUCER = "0x" + "22" * 32
TARGET = "/exchange/v1/publications/abc/versions/1/package"


@pytest.fixture
def certificates(tmp_path):
    for name, age in (("valid", 0), ("untrusted", 0), ("expired", 100)):
        recipe_tls.provision(tmp_path / name, b"test-only-randomized-by-tmp-dir",
                             now=datetime.now(timezone.utc) - timedelta(days=age))
    return tmp_path


@contextmanager
def server(directory, *, redirect=False):
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, dict(self.headers)))
            self.send_response(302 if redirect else 200)
            if redirect:
                self.send_header("Location", "http://localhost:9/forbidden-downgrade")
            self.end_headers()
            self.wfile.write(b"encrypted-packet")
        def log_message(self, *args):
            pass
    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / "servers/edge/cert.pem", directory / "servers/edge/key.pem")
    http.socket = context.wrap_socket(http.socket, server_side=True)
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{http.server_port}", requests
    finally:
        http.shutdown()
        http.server_close()
        thread.join()


def client(ca):
    signer = RequestSigner(SENDER, "request-test-v1", Ed25519PrivateKey.generate(), 20261)
    return ExchangeClient(lambda: signer, ca_file=str(ca))


def test_signed_exchange_uses_explicit_ca_and_preserves_request(certificates):
    ca = certificates / "valid/trust/ca.pem"
    with server(certificates / "valid") as (url, requests):
        status, raw, _ = client(ca).get(url, PRODUCER, TARGET, 4096)
    assert (status, raw) == (200, b"encrypted-packet")
    assert len(requests) == 1 and requests[0][0] == TARGET
    assert requests[0][1]["CTI-Share-Org"] == SENDER
    assert requests[0][1]["CTI-Share-Signature"]


@pytest.mark.parametrize("server_name,ca_name", [("valid", "untrusted"), ("expired", "expired")])
def test_untrusted_or_expired_certificate_never_reaches_http_handler(certificates, server_name, ca_name):
    with server(certificates / server_name) as (url, requests):
        with pytest.raises(ProblemError) as error:
            client(certificates / ca_name / "trust/ca.pem").get(url, PRODUCER, TARGET, 4096)
        assert error.value.code == "PRODUCER_UNAVAILABLE"
        assert requests == []


def test_http_redirect_is_returned_without_following_it(certificates):
    with server(certificates / "valid", redirect=True) as (url, requests):
        status, _, _ = client(certificates / "valid/trust/ca.pem").get(url, PRODUCER, TARGET, 4096)
        assert status == 302
        assert len(requests) == 1


@pytest.mark.parametrize("endpoint", ["http://localhost:9", "https://u:p@localhost", "https://localhost/path",
                                    "https://localhost?x=1", "https://localhost:bad", "https://[bad",
                                    "https://localhost\n", "https://localhost#x"])
def test_http_and_malformed_origins_are_rejected_before_signing(endpoint):
    def forbidden():
        pytest.fail("Une origine refusée ne doit pas déclencher la signature ou le réseau")
    with pytest.raises(ProblemError) as error:
        ExchangeClient(forbidden).get(endpoint, PRODUCER, TARGET, 4096)
    assert error.value.code == "PRODUCER_UNAVAILABLE"
