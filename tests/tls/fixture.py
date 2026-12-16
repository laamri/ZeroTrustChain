"""Backend synthétique de transport ; aucun compte, IOC ou service MISP réel."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/v1/auth/session":
            self.send_response(401)
            self.end_headers()
            return
        if self.path.startswith("/exchange/v1/"):
            assert self.headers.get("CTI-Share-Signature")
            assert not self.headers.get("Cookie")
            raw = b"encrypted-packet"
        else:
            raw = json.dumps({"fixture": sys.argv[2]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
