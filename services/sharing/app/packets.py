"""Paquet chiffré CTI1 et empreinte (SCRUM-31 / US-022).

Implémente Docs/contracts/v1/crypto/packet-format.md (ADR-001, D5) sans réseau ni disque :

    clair `plaintext` (JSON) ─JCS─▶ octets ─AES-256-GCM(clé, nonce, AAD)─▶ fichier
    fichier = b"CTI1" || nonce(12) || chiffré || tag(16)
    empreinte = "0x" + SHA-256(fichier complet)
    AAD = "CTI-SHARE/v1|pkg|<publication_id>|<version>|<producer_org_id>"

- clé de 256 bits et nonce de 96 bits tirés du CSPRNG du système **pour chaque paquet** ;
- la clé n'est rendue qu'en mémoire (`ContentKey`) : jamais écrite, jamais journalisée, jamais
  représentée en texte ; son enveloppement pour les destinataires relève de US-023 ;
- primitives de `cryptography` (pyca) uniquement : aucune primitive maison.

Erreurs (`PacketError.code`, codes du contrat) : FORMAT_INVALID, DECRYPT_FAILED, HASH_MISMATCH,
PAYLOAD_TOO_LARGE, VALIDATION_FAILED. Les messages ne contiennent ni clé, ni clair, ni IOC.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import schemas

DOMAIN = "CTI-SHARE/v1"
MAGIC = b"CTI1"                     # version 1 du format binaire
KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = len(MAGIC) + NONCE_LEN
MAX_PACKET_BYTES = 10 * 1024 * 1024  # PAYLOAD_TOO_LARGE au-delà (contrat : 10 Mio)
MIN_PACKET_BYTES = HEADER_LEN + 1 + TAG_LEN
MAX_PLAINTEXT_BYTES = MAX_PACKET_BYTES - HEADER_LEN - TAG_LEN
PLAINTEXT_SCHEMA = "plaintext.schema.json"
BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
SHA256_REF = re.compile(r"^0x[0-9a-f]{64}$")


class PacketError(Exception):
    """Refus explicite ; le message ne contient jamais de secret ni de contenu."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# --------------------------------------------------------------------------- clé de contenu
class ContentKey:
    """Clé AES-256 du paquet, en mémoire seulement : ni texte, ni sérialisation, ni égalité naïve."""

    __slots__ = ("_key",)

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
            raise PacketError("VALIDATION_FAILED", "clé de contenu : 32 octets attendus")
        self._key = bytes(key)

    def material(self) -> bytes:
        """Octets de la clé, pour l'enveloppement (US-023) : à ne jamais écrire ni journaliser."""
        return self._key

    def __repr__(self) -> str:
        return "ContentKey(<masquée>)"

    __str__ = __repr__

    def __eq__(self, other) -> bool:
        return isinstance(other, ContentKey) and hmac.compare_digest(self._key, other._key)

    __hash__ = None  # type: ignore[assignment]

    def __reduce__(self):
        raise TypeError("ContentKey ne peut pas être sérialisée")

    def __copy__(self):
        raise TypeError("ContentKey ne peut pas être copiée")

    __deepcopy__ = lambda self, memo: self.__copy__()  # noqa: E731


@dataclass(frozen=True)
class PacketContext:
    """Contexte authentifié (AAD) : publication, version et organisation productrice."""

    publication_id: str
    version: int
    producer_org_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.publication_id, str) or not BYTES32.fullmatch(self.publication_id):
            raise PacketError("VALIDATION_FAILED", "publication_id : bytes32 minuscule attendu")
        if not isinstance(self.producer_org_id, str) or not BYTES32.fullmatch(self.producer_org_id):
            raise PacketError("VALIDATION_FAILED", "producer_org_id : bytes32 minuscule attendu")
        if type(self.version) is not int or not 1 <= self.version <= 65535:
            raise PacketError("VALIDATION_FAILED", "version : entier de 1 à 65535 attendu")

    def aad(self) -> bytes:
        return f"{DOMAIN}|pkg|{self.publication_id}|{self.version}|{self.producer_org_id}".encode("ascii")


@dataclass(frozen=True, repr=False)
class SealedPacket:
    """Résultat d'une préparation : fichier exact, empreinte, taille et clé (mémoire seulement)."""

    blob: bytes
    ciphertext_sha256: str
    size: int
    context: PacketContext
    key: ContentKey

    def __repr__(self) -> str:
        return f"SealedPacket(size={self.size}, ciphertext_sha256={self.ciphertext_sha256})"

    def __reduce__(self):
        raise TypeError("SealedPacket contient une clé : sérialisation interdite")


# --------------------------------------------------------------------------- sérialisation
def _no_float(value: str):
    raise PacketError("FORMAT_INVALID", "nombre non entier interdit dans CTI-SHARE/v1")


def _no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise PacketError("FORMAT_INVALID", "clé JSON dupliquée")
        obj[key] = value
    return obj


def canonical_json(obj) -> bytes:
    """JCS (RFC 8785) restreint au profil v1 : ni flottant ni clé non textuelle."""
    def check(o) -> None:
        if isinstance(o, float):
            raise PacketError("VALIDATION_FAILED", "nombre non entier interdit dans CTI-SHARE/v1")
        if isinstance(o, dict):
            for k, v in o.items():
                if not isinstance(k, str):
                    raise PacketError("VALIDATION_FAILED", "clé d'objet non textuelle")
                check(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                check(v)
    check(obj)
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError):
        raise PacketError("VALIDATION_FAILED", "objet non sérialisable en JSON canonique") from None


def _check_plaintext(obj, context: PacketContext, code: str, profile: str = PLAINTEXT_SCHEMA) -> None:
    if not isinstance(obj, dict):
        raise PacketError(code, "le clair doit être un objet plaintext")
    if profile not in (PLAINTEXT_SCHEMA, "assessment-plaintext.schema.json"):
        raise PacketError(code, "profil de contenu non pris en charge")
    bad = schemas.errors(profile, obj)
    if bad:
        raise PacketError(code, "clair non conforme à plaintext.schema.json : " + ", ".join(bad))
    if (obj["publication_id"], obj["version"], obj["producer_org_id"]) != (
            context.publication_id, context.version, context.producer_org_id):
        raise PacketError(code, "contexte du clair différent du contexte authentifié")


# --------------------------------------------------------------------------- aléa
class _FreshnessGuard:
    """Refuse qu'un même aléa (clé ou nonce) resserve dans ce processus : protège contre un
    générateur défaillant. Ne conserve que des empreintes salées (sel aléatoire en mémoire)."""

    def __init__(self, capacity: int = 65536) -> None:
        self._salt = os.urandom(32)
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self._capacity = capacity
        self._lock = threading.Lock()

    def claim(self, kind: bytes, value: bytes) -> None:
        tag = hashlib.blake2b(kind + value, key=self._salt, digest_size=16).digest()
        with self._lock:
            if tag in self._seen:
                raise PacketError("VALIDATION_FAILED", "aléa déjà utilisé : générateur défaillant, préparation refusée")
            self._seen[tag] = None
            if len(self._seen) > self._capacity:
                self._seen.popitem(last=False)


_guard = _FreshnessGuard()


def _random(length: int) -> bytes:
    return os.urandom(length)  # CSPRNG du système


# --------------------------------------------------------------------------- préparation
def seal(plaintext: bytes, key: ContentKey, nonce: bytes, context: PacketContext) -> bytes:
    """Chiffrement déterministe pour une clé et un nonce donnés (vecteurs de test).

    En production, passer par `prepare`, qui tire clé et nonce frais."""
    if len(nonce) != NONCE_LEN:
        raise PacketError("VALIDATION_FAILED", "nonce : 12 octets attendus")
    if not plaintext:
        raise PacketError("VALIDATION_FAILED", "clair vide")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise PacketError("PAYLOAD_TOO_LARGE", "paquet supérieur à 10 Mio")
    return MAGIC + nonce + AESGCM(key.material()).encrypt(nonce, plaintext, context.aad())


def fingerprint(blob: bytes) -> str:
    """Empreinte de référence : SHA-256 de tous les octets du fichier, préfixée 0x."""
    return "0x" + hashlib.sha256(blob).hexdigest()


def prepare(plaintext_obj: dict, context: PacketContext, *, profile: str = PLAINTEXT_SCHEMA) -> SealedPacket:
    """Sérialise, chiffre avec une clé et un nonce neufs, et calcule l'empreinte du fichier."""
    _check_plaintext(plaintext_obj, context, "VALIDATION_FAILED", profile)
    plaintext = canonical_json(plaintext_obj)
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise PacketError("PAYLOAD_TOO_LARGE", "paquet supérieur à 10 Mio")
    raw_key, nonce = _random(KEY_LEN), _random(NONCE_LEN)
    if len(raw_key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise PacketError("VALIDATION_FAILED", "aléa de taille inattendue")
    _guard.claim(b"key", raw_key)
    _guard.claim(b"nonce", nonce)
    key = ContentKey(raw_key)
    blob = seal(plaintext, key, nonce, context)
    return SealedPacket(blob=blob, ciphertext_sha256=fingerprint(blob), size=len(blob), context=context, key=key)


# --------------------------------------------------------------------------- ouverture
def check_format(blob: bytes) -> None:
    """Version et tailles du fichier, avant tout déchiffrement."""
    if not isinstance(blob, (bytes, bytearray)):
        raise PacketError("FORMAT_INVALID", "fichier binaire attendu")
    if len(blob) > MAX_PACKET_BYTES:
        raise PacketError("PAYLOAD_TOO_LARGE", "paquet supérieur à 10 Mio")
    if blob[:3] == MAGIC[:3] and blob[:4] != MAGIC:
        raise PacketError("FORMAT_INVALID", "version de format de paquet non prise en charge")
    if blob[:4] != MAGIC:
        raise PacketError("FORMAT_INVALID", "en-tête CTI1 absent")
    if len(blob) < MIN_PACKET_BYTES:
        raise PacketError("FORMAT_INVALID", "fichier tronqué")


def open_packet(blob: bytes, key: ContentKey, context: PacketContext, expected_sha256: str | None = None,
                *, profile: str = PLAINTEXT_SCHEMA) -> dict:
    """Vérifie dans l'ordre du contrat (§5) : empreinte, format, déchiffrement, clair, contexte."""
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not SHA256_REF.fullmatch(expected_sha256):
            raise PacketError("VALIDATION_FAILED", "empreinte attendue : 0x + 64 hexadécimaux")
        if not hmac.compare_digest(fingerprint(bytes(blob)), expected_sha256):
            raise PacketError("HASH_MISMATCH", "empreinte du fichier différente de la référence")
    check_format(blob)
    if not isinstance(key, ContentKey):
        raise PacketError("DECRYPT_FAILED", "clé de contenu invalide")
    nonce, body = bytes(blob[len(MAGIC):HEADER_LEN]), bytes(blob[HEADER_LEN:])
    try:
        plaintext = AESGCM(key.material()).decrypt(nonce, body, context.aad())
    except InvalidTag:
        raise PacketError("DECRYPT_FAILED", "déchiffrement impossible : fichier, clé ou contexte invalide") from None
    try:
        obj = json.loads(plaintext.decode("utf-8"), parse_float=_no_float, parse_constant=_no_float,
                         object_pairs_hook=_no_duplicates)
    except PacketError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise PacketError("FORMAT_INVALID", "clair non JSON UTF-8") from None
    if canonical_json(obj) != plaintext:
        raise PacketError("FORMAT_INVALID", "clair non canonique (JCS)")
    _check_plaintext(obj, context, "FORMAT_INVALID", profile)
    return obj
