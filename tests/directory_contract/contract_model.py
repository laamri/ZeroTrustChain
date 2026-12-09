"""Sequential TEST ORACLE only. No HTTP server, production admission or persistence."""
import hashlib
import json
import re
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/contracts"))
import ctishare_crypto as crypto


class Refusal(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)  # Never include submitted material.


@dataclass(frozen=True)
class Admission:
    publisher: str
    status: str
    signing_key: object
    signing_kid: str
    candidate_pem: str


class AdmissionPort(Protocol):
    def resolve(self, org_id: str) -> Admission | None: ...


def fingerprint(pem):
    try:
        key = serialization.load_pem_public_key(pem.encode())
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
            raise ValueError()
        return key, crypto.public_key_fingerprint(key)
    except (ValueError, TypeError, AttributeError):
        raise Refusal("VALIDATION_FAILED") from None


class DirectoryModel:
    def __init__(self, admission: AdmissionPort, validate):
        self.admission = admission
        self.validate = validate
        self.entries, self.operations, self.nonces = {}, {}, {}
        self.chain_id = 20261
        self.coordinator = "0x" + "d" * 64

    def active(self, org):
        record = self.admission.resolve(org)
        if record is None:
            raise Refusal("NOT_FOUND")
        if record.status != "active":
            raise Refusal("ORG_NOT_ACTIVE")
        return record

    def authenticate(self, fields, signature, now):
        try:
            crypto.check_freshness(fields["date"], now)
        except PermissionError:
            raise Refusal("CLOCK_SKEW") from None
        except (KeyError, ValueError):
            raise Refusal("UNAUTHENTICATED") from None
        record = self.admission.resolve(fields["org_id"])
        if record is None or record.signing_kid != fields["kid"]:
            raise Refusal("SIGNATURE_INVALID")
        if not re.fullmatch(r"[A-Za-z0-9_-]{22}", fields["nonce"]):
            raise Refusal("UNAUTHENTICATED")
        checked = dict(fields, chain_id=self.chain_id, recipient_org_id=self.coordinator)
        try:
            crypto.verify_request(record.signing_key, signature, **checked)
        except Exception:
            raise Refusal("SIGNATURE_INVALID") from None
        timestamp = datetime.fromisoformat(now.replace("Z", "+00:00")).timestamp()
        nonce = (fields["org_id"], fields["nonce"])
        if self.nonces.get(nonce, 0) > timestamp:
            raise Refusal("REPLAY_DETECTED")
        self.nonces[nonce] = timestamp + 600
        self.active(fields["org_id"])
        return fields["org_id"]

    def declare(self, caller, target, body, header, now, *, trusted_local_role="org_admin"):
        if trusted_local_role != "org_admin":
            raise Refusal("ROLE_FORBIDDEN")
        self.active(caller)
        if caller != target:
            raise Refusal("ACCESS_DENIED")
        try:
            data = json.loads(body)
            self.validate(data)
            if str(uuid.UUID(header, version=4)) != header or data["operation_id"] != header:
                raise ValueError()
        except Exception:
            raise Refusal("VALIDATION_FAILED") from None
        route = f"/api/v1/directory/organizations/{target}/encryption-keys"
        operation = (caller, "POST", route, header)
        digest = hashlib.sha256(body).hexdigest()
        if operation in self.operations:
            old_hash, entry = self.operations[operation]
            if digest != old_hash:
                raise Refusal("IDEMPOTENCY_CONFLICT")
            return dict(entry)
        if target in self.entries:
            raise Refusal("CONFLICT")
        key, actual = fingerprint(data["public_key_pem"])
        if actual != data["fingerprint_sha256"]:
            raise Refusal("VALIDATION_FAILED")
        admitted = self.active(target)
        if actual != fingerprint(admitted.candidate_pem)[1]:
            raise Refusal("VALIDATION_FAILED")
        entry = {k: data[k] for k in ("kid", "alg")}
        entry.update(org_id=target, publisher_account=admitted.publisher, modulus_bits=3072,
                     public_key_pem=key.public_bytes(serialization.Encoding.PEM,
                         serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                     fingerprint_sha256=actual, not_before=now)
        self.entries[target] = entry
        self.operations[operation] = (digest, dict(entry))
        return dict(entry)

    def read(self, caller, target, kid):
        self.active(caller)
        admitted = self.active(target)
        entry = self.entries.get(target)
        if entry is None or entry["kid"] != kid:
            raise Refusal("NOT_FOUND")
        if entry["publisher_account"].lower() != admitted.publisher.lower():
            raise Refusal("ACCESS_DENIED")
        return dict(entry)
