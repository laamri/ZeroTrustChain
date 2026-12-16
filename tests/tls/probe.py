"""Sondes exécutées depuis frontend et depuis le réseau d'échange A."""
import json
import os
import socket
import ssl
import sys
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app.receptions import ExchangeClient, RequestSigner

context = ssl.create_default_context(cafile="/run/ztc/trust/ca.pem")
if sys.argv[1] == "user":
    with httpx.Client(verify=context, trust_env=False, follow_redirects=False, timeout=3) as client:
        origin = "https://org-a.localhost:8445"
        for attempt in range(30):
            try:
                response = client.get(origin + "/status/gateway")
                if response.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            raise AssertionError("Le frontal TLS ne devient pas prêt")
        response = client.get(origin + "/")
        assert response.status_code == 200 and '<div id="root">' in response.text
        assert response.headers["Strict-Transport-Security"] == "max-age=86400"
        assert client.get(origin + "/api/v1/auth/session").status_code == 401
        for path in ("/internal/sharing/health", "/exchange/v1/publications/x", "/status/org-a/cti"):
            assert client.get(origin + path).status_code == 404, path
        assert client.get(origin + "/", headers={"Host": "org-b.localhost"}).status_code == 421
        # Du HTTP sur le port TLS est rejeté, sans contenu ni redirection vers une API.
        assert client.get("http://org-a.localhost:8445/").status_code == 400
    with httpx.Client(verify=True, trust_env=False, timeout=3) as client:
        try:
            client.get("https://org-a.localhost:8445/")
        except httpx.ConnectError:
            pass
        else:
            raise AssertionError("La CA locale a été acceptée sans configuration explicite")
    targets = json.loads(os.environ["INTERNAL_TARGETS"])
    for name, ip, port in targets:
        try:
            with socket.create_connection((ip, port), timeout=0.4):
                raise AssertionError(f"Port interne accessible depuis frontend : {name}:{port}")
        except (TimeoutError, ConnectionError, OSError):
            pass
    print(f"HTTPS UI/API, refus HTTP/CA/Host et {len(targets)} accès directs refusés : OK", flush=True)
else:
    signer = RequestSigner("0x" + "11" * 32, "request-test-v1", Ed25519PrivateKey.generate(), 20261)
    client = ExchangeClient(lambda: signer, ca_file="/run/ztc/trust/ca.pem")
    status, body, _ = client.get("https://exchange-b.localhost:8445", "0x" + "22" * 32,
                               "/exchange/v1/publications/abc/versions/1/package", 4096)
    assert (status, body) == (200, b"encrypted-packet")
    print("Échange A → B signé via le frontal HTTPS et sa CA explicite : OK", flush=True)
