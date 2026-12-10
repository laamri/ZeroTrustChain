"""Operator-only enrollment: verified provenance is an operational trust decision, never an HTTP claim."""
import base64
import hashlib
import hmac
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ztc_auth import ProblemError

from .adapters import parse_approved_admission
from .domain import ORG, ADDRESS


class GatewayEnrollmentService:
    def __init__(self, membership, store, registry, clock):
        self.membership, self.store, self.registry, self.clock = membership, store, registry, clock

    def enroll(self, *, org_id, org_slug, publisher_account, public_pem, verified_fingerprint,
               verified_source, operator):
        if not ORG.fullmatch(org_id) or not ADDRESS.fullmatch(publisher_account):
            raise ProblemError("VALIDATION_FAILED", "Invalid enrollment identity.")
        admission = self.membership.approved_admission(org_id)
        if admission is None:
            raise ProblemError("NOT_FOUND", "Approved admission required.")
        if admission["org_slug"] != org_slug or admission["publisher_account"].lower() != publisher_account.lower():
            raise ProblemError("ACCESS_DENIED", "Enrollment identity does not match admission.")
        registered = self.registry.resolve(org_id)
        if registered is None or not registered.active:
            raise ProblemError("ORG_NOT_ACTIVE")
        if registered.publisher_account.lower() != publisher_account.lower():
            raise ProblemError("ACCESS_DENIED")
        try:
            if not all(isinstance(v, str) and 1 <= len(v.strip()) <= 500 and
                       not any(ord(c) < 32 for c in v) for v in (verified_source, operator)):
                raise ValueError()
            if not re.fullmatch(r"0x[0-9a-f]{64}", verified_fingerprint):
                raise ValueError()
            if not isinstance(public_pem, bytes) or len(public_pem) > 4096 or not re.fullmatch(
                    rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?", public_pem):
                raise ValueError()
            key = serialization.load_pem_public_key(public_pem)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError()
            raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            fingerprint = "0x" + hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(fingerprint, verified_fingerprint):
                raise ValueError()
            public_key = base64.urlsafe_b64encode(raw).decode().rstrip("=")
            parse_approved_admission({**admission, "gateway_service_token_public_key": public_key}, org_id)
        except Exception:
            raise ProblemError("VALIDATION_FAILED", "Invalid Gateway key or independently verified fingerprint.") from None
        return self.store.enroll_gateway(dict(org_id=org_id, org_slug=org_slug,
            publisher_account=publisher_account.lower(), public_key=public_key, fingerprint_sha256=fingerprint,
            verified_source=verified_source.strip(), operator=operator.strip(),
            verified_at=self.clock().replace(microsecond=0).isoformat().replace("+00:00", "Z")))
