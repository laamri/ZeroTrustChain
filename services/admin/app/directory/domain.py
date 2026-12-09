"""Public material and explicit ports for admission and on-chain identity."""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from ztc_auth import ProblemError
from ctishare_crypto import public_key_fingerprint

ORG = re.compile(r"0x[0-9a-f]{64}")
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
KID = re.compile(r"[a-z0-9-]{3,64}")


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError("invalid UTC date")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.microsecond or result.utcoffset().total_seconds() != 0:
        raise ValueError("invalid UTC date")
    return result


def public_rsa(pem):
    try:
        if not isinstance(pem, str) or len(pem) > 8192:
            raise ValueError()
        # Only a single SPKI public-key PEM block is accepted, never a mixed bundle.
        if not re.fullmatch(r"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?", pem):
            raise ValueError()
        key = serialization.load_pem_public_key(pem.encode("ascii"))
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
            raise ValueError()
        canonical = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        return canonical, public_key_fingerprint(key)
    except (ValueError, TypeError, UnicodeError):
        raise ProblemError("VALIDATION_FAILED", "Invalid public encryption key.") from None


@dataclass(frozen=True)
class SigningKey:
    kid: str
    key: ed25519.Ed25519PublicKey
    not_before: datetime
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class ApprovedOrganization:
    org_id: str
    publisher_account: str
    org_slug: str
    candidate_pem: str
    signing_keys: tuple[SigningKey, ...]
    gateway_key: ed25519.Ed25519PublicKey


@dataclass(frozen=True)
class RegistryOrganization:
    publisher_account: str
    active: bool


class AdmissionSource(Protocol):
    def resolve(self, org_id: str) -> ApprovedOrganization | None: ...


class OrganizationRegistry(Protocol):
    def resolve(self, org_id: str) -> RegistryOrganization | None: ...
