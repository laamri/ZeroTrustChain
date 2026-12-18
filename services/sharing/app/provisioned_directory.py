"""Local public-key publication and signed, TLS-verified reads of the coordinator directory."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from ctishare_crypto import public_key_fingerprint, sign_request
from fastapi import Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from ztc_auth import ProblemError, PublicKeyFile, ServiceTokenAuthenticator, current_principal
from ztc_auth.problems import STATUS

BASE = "/api/v1/sharing/directory"
DELEGATION = "x-ztc-admin-delegation"
ORG = re.compile(r"0x[0-9a-f]{64}")
KID = re.compile(r"[a-z0-9-]{3,64}")
OPERATION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
ENTRY_FIELDS = {"org_id", "publisher_account", "kid", "alg", "modulus_bits", "public_key_pem",
                "fingerprint_sha256", "not_before"}


def read_file(path, limit=16384):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError()
    return data


def public_rsa(pem):
    if not isinstance(pem, str) or len(pem) > 8192 or not re.fullmatch(
            r"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?", pem):
        raise ValueError()
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(), public_key_fingerprint(key)


class DirectoryClient:
    def __init__(self, settings, *, transport=None):
        self.settings, self.config, self.transport = settings, settings.directory, transport
        self.org_id = os.environ["ORG_ID"]
        self.gateway_file = Path(os.environ.get("GATEWAY_PUBLIC_KEY_FILE", "/run/ztc/gateway-pub/service-token-ed25519.pub"))

    def material(self, *, signing=False):
        if self.config is None:
            raise ProblemError("INTERNAL", "Organisation admise et annuaire à configurer par l'opérateur.")
        try:
            c = self.config
            binding = json.loads(read_file(c["DIRECTORY_IDENTITY_FILE"]))
            manifest = json.loads(read_file(c["DIRECTORY_KEY_MANIFEST_FILE"]))
            if set(binding) != {"org_id", "org_slug", "publisher_account", "provisioned_org_id"}:
                raise ValueError()
            if (binding["org_id"] != self.org_id or binding["org_slug"] != self.settings.org_slug
                    or binding["provisioned_org_id"] != manifest["org_id"]
                    or not ORG.fullmatch(binding["provisioned_org_id"])
                    or not re.fullmatch(r"0x[0-9a-fA-F]{40}", binding["publisher_account"])
                    or int(binding["publisher_account"][2:], 16) == 0
                    or binding["publisher_account"].lower() != manifest["keys"]["transaction"]["address"].lower()):
                raise ValueError()
            encryption, request_key = manifest["keys"]["encryption"], manifest["keys"]["request_signing"]
            if encryption["alg"] != "RSA-OAEP-256" or request_key["alg"] != "Ed25519":
                raise ValueError()
            if not KID.fullmatch(encryption["kid"]) or not KID.fullmatch(request_key["kid"]):
                raise ValueError()
            pem, fingerprint = public_rsa(read_file(c["DIRECTORY_RSA_PUBLIC_FILE"], 8192).decode("ascii"))
            legacy = "0x" + hashlib.sha256(pem.encode("ascii")).hexdigest()
            if encryption.get("modulus_bits") != 3072 or encryption["fingerprint_sha256"] not in (fingerprint, legacy):
                raise ValueError()
            # DER/SPKI adaptation is explicit in the UI. Never edit the provisioner's manifest or kid.
            result = dict(org_id=self.org_id, publisher_account=binding["publisher_account"].lower(),
                          kid=encryption["kid"], alg="RSA-OAEP-256", modulus_bits=3072, public_key_pem=pem,
                          fingerprint_sha256=fingerprint,
                          provisioned_fingerprint_sha256=encryption["fingerprint_sha256"],
                          metadata_migration_required=encryption["fingerprint_sha256"] != fingerprint)
            private = None
            if signing:
                private = serialization.load_pem_private_key(read_file(c["DIRECTORY_REQUEST_SIGNING_KEY_FILE"], 4096), None)
                if not isinstance(private, ed25519.Ed25519PrivateKey):
                    raise ValueError()
                raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                if base64.urlsafe_b64encode(raw).decode().rstrip("=") != request_key["public_key"]:
                    raise ValueError()
                gateway = PublicKeyFile(self.gateway_file).get()
                if gateway is None or raw == gateway.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw):
                    raise ValueError()
            return result, request_key["kid"], private
        except Exception:
            raise ProblemError("INTERNAL", "Identité admise ou matériel de clés local incohérent.") from None

    def provisioned(self):
        return self.material()[0]

    def publish(self, principal, delegation, operation_id, previous_kid=None):
        delegated = ServiceTokenAuthenticator(PublicKeyFile(self.gateway_file), service="admin",
            org_slug=self.settings.org_slug, org_id=self.org_id)({"authorization": delegation}, {})
        if (delegated.user_id, delegated.org_id, delegated.role) != (principal.user_id, principal.org_id, principal.role):
            raise ProblemError("ACCESS_DENIED")
        if principal.role != "org_admin":
            raise ProblemError("ROLE_FORBIDDEN")
        entry = self.provisioned()
        data = {name: entry[name] for name in ("kid", "alg", "public_key_pem", "fingerprint_sha256")}
        data["operation_id"] = operation_id
        if previous_kid is not None:
            if not KID.fullmatch(previous_kid):
                raise ProblemError('VALIDATION_FAILED')
            data['previous_kid'] = previous_kid
        body = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        return self.call("POST", self.org_id, entry["kid"], body, delegation, operation_id)

    def read(self, org_id, kid):
        return self.call("GET", org_id, kid)

    def own_key(self):
        entry = self.provisioned()
        return OwnKey(entry["kid"], entry["public_key_pem"], entry["fingerprint_sha256"])

    def own_entry(self):
        own = self.own_key()
        try:
            return self.read(self.org_id, own.kid)[0]
        except ProblemError as error:
            if error.code == "NOT_FOUND":
                return None
            raise

    def listing(self):
        data, _ = self.call("GET", self.org_id, None, target="/api/v1/directory/organizations")
        return data

    def verify(self, org_id):
        """US-021 uses the same provisioned signer and verified TLS transport as publication."""
        return verify_entry(self.entry(org_id), org_id, datetime.now(timezone.utc))

    def request_signer(self):
        """US-031 : clé Ed25519 provisionnée de signature des requêtes d'échange."""
        from app.receptions import RequestSigner
        _, kid, private = self.material(signing=True)
        return RequestSigner(self.org_id, kid, private, int(self.config["CHAIN_ID"]))

    def entry(self, org_id):
        """US-029 : entrée brute (clés de signature des requêtes d'échange), mêmes refus que verify."""
        try:
            entry, _ = self.call("GET", org_id, None)
            if not isinstance(entry, dict):
                raise DirectoryUnavailable("Annuaire indisponible ou réponse non vérifiable.")
            return entry
        except ProblemError as error:
            if error.code in {"NOT_FOUND", "ORG_NOT_ACTIVE", "ACCESS_DENIED", "UNAUTHENTICATED", "SIGNATURE_INVALID"}:
                raise RecipientRejected("Organisation ou accès annuaire non vérifié.") from None
            raise DirectoryUnavailable("Annuaire indisponible ou réponse non vérifiable.") from None

    def call(self, method, org_id, kid, body=b"", delegation=None, operation_id=None, *, target=None):
        if not ORG.fullmatch(org_id) or (kid is not None and not KID.fullmatch(kid)):
            raise ProblemError("VALIDATION_FAILED")
        local, signing_kid, private = self.material(signing=True)
        c = self.config
        listing = target == "/api/v1/directory/organizations"
        if target is None:
            target = f"/api/v1/directory/organizations/{org_id}/encryption-keys"
            if method == "GET":
                target = f"/api/v1/directory/organizations/{org_id}" if kid is None else target + "/" + kid
        date = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        nonce = secrets.token_urlsafe(16)
        signature = sign_request(private, chain_id=c["CHAIN_ID"], org_id=self.org_id, kid=signing_kid,
            recipient_org_id=c["DIRECTORY_COORDINATOR_ORG_ID"], method=method, target=target,
            body=body, date=date, nonce=nonce)
        headers = {"CTI-Share-Org": self.org_id, "CTI-Share-Kid": signing_kid, "CTI-Share-Date": date,
            "CTI-Share-Nonce": nonce, "CTI-Share-Content-SHA256": hashlib.sha256(body).hexdigest(),
            "CTI-Share-Signature": signature, "Accept": "application/json"}
        if method == "POST":
            headers.update({"Authorization": delegation, "Idempotency-Key": operation_id, "Content-Type": "application/json"})
        try:
            context = ssl.create_default_context(cafile=c["DIRECTORY_CA_FILE"])
            with httpx.Client(verify=context, transport=self.transport, trust_env=False, follow_redirects=False,
                              timeout=httpx.Timeout(15, connect=3)) as client:
                with client.stream(method, c["DIRECTORY_URL"].rstrip("/") + target, content=body, headers=headers) as response:
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        raw.extend(chunk)
                        if len(raw) > (524288 if listing else 16384):
                            raise ValueError()
                    data = json.loads(raw)
                    expected = 201 if method == "POST" else 200
                    if response.status_code != expected:
                        code = data.get("code") if isinstance(data, dict) else None
                        if code in STATUS and STATUS[code] == response.status_code:
                            raise ProblemError(code)
                        raise ValueError()
                    if listing:
                        if (not isinstance(data, dict) or not isinstance(data.get("items"), list)
                                or _when(data.get("signed_at")) is None):
                            raise ValueError()
                        items = []
                        for entry in data["items"]:
                            entry_org = entry.get("org_id") if isinstance(entry, dict) else None
                            if not isinstance(entry_org, str) or not ORG.fullmatch(entry_org):
                                continue
                            try:
                                key = verify_entry(entry, entry_org, datetime.now(timezone.utc))
                            except RecipientRejected:
                                continue
                            items.append({"org_id": key.org_id, "display_name": key.display_name,
                                          "kid": key.kid, "fingerprint_sha256": key.fingerprint_sha256,
                                          "own": key.org_id == self.org_id})
                        return {"items": items, "signed_at": data["signed_at"]}, False
                    if kid is None:
                        fields = {"org_id", "display_name", "status", "publisher_account", "exchange_endpoint",
                                  "encryption_keys", "request_signing_keys", "created_at", "updated_at"}
                        if not isinstance(data, dict) or set(data) != fields or data["org_id"] != org_id:
                            raise ValueError()
                        verify_entry(data, org_id, datetime.now(timezone.utc))
                        return data, False
                    if (set(data) != ENTRY_FIELDS or data["org_id"] != org_id or data["kid"] != kid
                            or data["alg"] != "RSA-OAEP-256" or data["modulus_bits"] != 3072
                            or public_rsa(data["public_key_pem"])[1] != data["fingerprint_sha256"]
                            or not re.fullmatch(r"0x[0-9a-fA-F]{40}", data["publisher_account"])
                            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", data["not_before"])):
                        raise ValueError()
                    if method == "POST" and (data["fingerprint_sha256"] != local["fingerprint_sha256"]
                            or data["publisher_account"].lower() != local["publisher_account"]):
                        raise ValueError()
                    # A regex alone accepts impossible dates, contrary to the normative Timestamp format.
                    datetime.strptime(data["not_before"], "%Y-%m-%dT%H:%M:%SZ")
                    replayed = response.headers.get("idempotency-replayed", "false") == "true"
                    return data, replayed
        except ProblemError:
            raise
        except Exception:
            raise ProblemError("INTERNAL", "Annuaire indisponible ou réponse non vérifiable.") from None


def register(app, client):
    @app.get(BASE + "/encryption-key")
    def provisioned_key():
        return client.provisioned()

    @app.post(BASE + "/encryption-key")
    async def publish_key(request: Request):
        names = [name.decode().lower() for name, _ in request.scope["headers"]]
        if any(names.count(name) > 1 for name in (DELEGATION, "authorization", "idempotency-key")):
            raise ProblemError("UNAUTHENTICATED")
        if request.query_params or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ProblemError("VALIDATION_FAILED")
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 256:
                raise ProblemError("PAYLOAD_TOO_LARGE")
        try:
            def unique_pairs(pairs):
                result = dict(pairs)
                if len(result) != len(pairs):
                    raise ValueError()
                return result
            data = json.loads(raw, object_pairs_hook=unique_pairs)
            if not {'operation_id'} <= set(data) <= {'operation_id', 'previous_kid'} or not OPERATION.fullmatch(data["operation_id"]):
                raise ValueError()
            if 'previous_kid' in data and not KID.fullmatch(data['previous_kid']):
                raise ValueError()
            if request.headers.get("idempotency-key") != data["operation_id"]:
                raise ValueError()
        except Exception:
            raise ProblemError("VALIDATION_FAILED") from None
        entry, replayed = await run_in_threadpool(client.publish, current_principal(request),
            request.headers.get(DELEGATION, ""), data["operation_id"], data.get('previous_kid'))
        return JSONResponse(entry, status_code=201, headers={"Idempotency-Replayed": str(replayed).lower(),
            "Location": f"{BASE}/organizations/{entry['org_id']}/encryption-keys/{entry['kid']}"})

    @app.get(BASE + "/organizations/{org_id}/encryption-keys/{kid}")
    def read_key(org_id: str, kid: str):
        return client.read(org_id, kid)[0]


# US-021 recipient validation remains available to existing callers.
from app.directory import (DirectoryConfig, DirectoryUnavailable, HttpDirectory,
    RecipientRejected, VerifiedKey, directory_from_env, fingerprint, signing_string, verify_entry)
from app.directory import OwnKey, _when
