"""Référence exécutable des formats CTI-SHARE/v1 (paquet CTI1, enveloppes, signature de requêtes).

Ce module sert aux vecteurs de test et aux mocks. Il n'est PAS l'implémentation
du service de partage : celui-ci devra produire des octets identiques.
Dépendance : cryptography (pyca). Aucune primitive maison.
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DOMAIN = "CTI-SHARE/v1"
MAGIC = b"CTI1"
NONCE_LEN = 12
TAG_LEN = 16


# ------------------------------------------------------------------ encodages
def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_json(obj) -> bytes:
    """JCS (RFC 8785) restreint : le contenu v1 ne contient ni flottant ni nombre non entier."""
    def check(o):
        if isinstance(o, float):
            raise ValueError("flottants interdits dans CTI-SHARE/v1")
        if isinstance(o, dict):
            for v in o.values():
                check(v)
        elif isinstance(o, list):
            for v in o:
                check(v)
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ paquet CTI1
def package_aad(publication_id: str, version: int, producer_org_id: str) -> bytes:
    return f"{DOMAIN}|pkg|{publication_id}|{version}|{producer_org_id}".encode("ascii")


def seal_package(plaintext: bytes, key: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Fichier = MAGIC(4) || nonce(12) || ciphertext || tag(16)."""
    if len(key) != 32 or len(nonce) != NONCE_LEN:
        raise ValueError("clé 256 bits et nonce 96 bits requis")
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_package(blob: bytes, key: bytes, aad: bytes) -> bytes:
    if blob[:4] != MAGIC or len(blob) < 4 + NONCE_LEN + TAG_LEN + 1:
        raise ValueError("FORMAT_INVALID")
    nonce, body = blob[4:4 + NONCE_LEN], blob[4 + NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, body, aad)  # lève InvalidTag si altéré


def package_ciphertext_hash(blob: bytes) -> str:
    """Empreinte enregistrée on-chain : SHA-256 des octets exacts du fichier, préfixée 0x."""
    return "0x" + sha256_hex(blob)


# ------------------------------------------------------------------ enveloppes RSA-OAEP
def envelope_label(publication_id: str, version: int, org_id: str) -> bytes:
    return f"{DOMAIN}|key|{publication_id}|{version}|{org_id}".encode("ascii")


def _oaep(label: bytes):
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=label)


def wrap_key(public_key, key: bytes, label: bytes) -> bytes:
    return public_key.encrypt(key, _oaep(label))


def unwrap_key(private_key, wrapped: bytes, label: bytes) -> bytes:
    return private_key.decrypt(wrapped, _oaep(label))


def public_key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "0x" + sha256_hex(der)


# ------------------------------------------------------------------ signature de requêtes
def signing_string(*, chain_id: int, org_id: str, kid: str, recipient_org_id: str, method: str,
                   target: str, body: bytes, date: str, nonce: str) -> bytes:
    lines = [DOMAIN, str(chain_id), org_id, kid, recipient_org_id, method.upper(), target,
             sha256_hex(body), date, nonce]
    for line in lines:
        if "\n" in line:
            raise ValueError("saut de ligne interdit dans un champ signé")
    return "\n".join(lines).encode("utf-8")


def sign_request(private_key: Ed25519PrivateKey, **fields) -> str:
    return b64u(private_key.sign(signing_string(**fields)))


def verify_request(public_key: Ed25519PublicKey, signature: str, **fields) -> None:
    public_key.verify(b64u_dec(signature), signing_string(**fields))  # lève InvalidSignature


# ------------------------------------------------------------------ fraîcheur et anti-rejeu
MAX_CLOCK_SKEW_S = 120          # |now - date| toléré
NONCE_RETENTION_S = 600         # >= 2 x MAX_CLOCK_SKEW_S, avec marge


def check_freshness(date: str, now: str, max_skew: int = MAX_CLOCK_SKEW_S) -> None:
    from datetime import datetime
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    delta = abs((datetime.strptime(now, fmt) - datetime.strptime(date, fmt)).total_seconds())
    if delta > max_skew:
        raise PermissionError("CLOCK_SKEW")


class ReplayCache:
    """Référence minimale : clé (org_id, nonce). En service, stockage partagé avec TTL = NONCE_RETENTION_S."""

    def __init__(self):
        self._seen: set[tuple[str, str]] = set()

    def check_and_store(self, org_id: str, nonce: str) -> None:
        key = (org_id, nonce)
        if key in self._seen:
            raise PermissionError("REPLAY_DETECTED")
        self._seen.add(key)
