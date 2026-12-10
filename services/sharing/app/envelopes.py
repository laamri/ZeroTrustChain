"""Enveloppes de la clé de paquet (SCRUM-32 / US-023, ADR-001 D6, packet-format.md §4).

La clé AES-256 d'un paquet (US-022, `packets.ContentKey`, en mémoire seulement) est enveloppée
pour chaque destinataire **et pour le producteur** :

    wrapped_key = RSA-OAEP(SHA-256, MGF1-SHA-256, label)(clé publique du destinataire, clé AES)
    label       = "CTI-SHARE/v1|key|<publication_id>|<version>|<org_id destinataire>"

- seules des clés **vérifiées** par l'annuaire (`directory.VerifiedKey` portant la clé publique dont
  l'empreinte DER/SPKI a été recoupée) sont utilisées ; l'empreinte est contrôlée à nouveau ici ;
- l'ensemble des destinataires doit être exactement celui du brouillon : un destinataire absent du
  brouillon, ou un destinataire du brouillon sans clé vérifiée, empêche toute création (rien n'est rendu) ;
- chaque enveloppe porte `org_id`, `kid` (version de la clé publique) et `alg`, et n'est valable que
  pour sa publication et sa version (label OAEP) ;
- le déballage refuse une enveloppe d'une autre organisation, d'une autre version de clé ou altérée,
  avec un seul message générique (`DECRYPT_FAILED`) et sans jamais rendre de clé partielle ;
- `KeyRing` garde toutes les versions de la clé privée de l'organisation (une par `kid`), pour que
  les paquets reçus ou produits avec une ancienne clé restent lisibles après renouvellement.

Hors périmètre : transfert réseau, politique on-chain et rotation de l'annuaire (US-036).
"""
from __future__ import annotations

import base64
import hmac
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from app import packets
from app.directory import KID, VerifiedKey, fingerprint

ALG = "RSA-OAEP-256"
RSA_BITS = 3072
WRAPPED_LEN = RSA_BITS // 8          # 384 octets
MAX_RECIPIENTS = 32
ORG_ID = re.compile(r"^0x[0-9a-f]{64}$")


class EnvelopeError(packets.PacketError):
    """Refus d'enveloppement ou de déballage ; message sans clé ni contenu."""


def label(publication_id: str, version: int, org_id: str) -> bytes:
    """Label OAEP contextuel (ADR-001 D6) : lie l'enveloppe à une publication, une version et un destinataire."""
    packets.PacketContext(publication_id, version, org_id)  # mêmes contrôles de forme que l'AAD
    return f"{packets.DOMAIN}|key|{publication_id}|{version}|{org_id}".encode("ascii")


def _oaep(lbl: bytes) -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=lbl)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise EnvelopeError("FORMAT_INVALID", "enveloppe : base64url attendu")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class Envelope:
    """Enveloppe d'une organisation pour une publication et une version données."""

    publication_id: str
    version: int
    org_id: str
    kid: str
    wrapped_key: bytes
    alg: str = ALG

    def __post_init__(self) -> None:
        label(self.publication_id, self.version, self.org_id)
        if not isinstance(self.kid, str) or not KID.fullmatch(self.kid):
            raise EnvelopeError("VALIDATION_FAILED", "kid invalide")
        if self.alg != ALG:
            raise EnvelopeError("VALIDATION_FAILED", "algorithme d'enveloppe non pris en charge")
        if not isinstance(self.wrapped_key, (bytes, bytearray)) or len(self.wrapped_key) != WRAPPED_LEN:
            raise EnvelopeError("FORMAT_INVALID", f"enveloppe : {WRAPPED_LEN} octets attendus")

    def manifest_entry(self) -> dict:
        """Entrée `envelopes[]` de `package.schema.json`."""
        return {"org_id": self.org_id, "kid": self.kid, "alg": self.alg, "wrapped_key": _b64u(bytes(self.wrapped_key))}

    @classmethod
    def from_manifest_entry(cls, entry: object, *, publication_id: str, version: int) -> "Envelope":
        if not isinstance(entry, dict) or set(entry) != {"org_id", "kid", "alg", "wrapped_key"}:
            raise EnvelopeError("FORMAT_INVALID", "entrée d'enveloppe invalide")
        return cls(publication_id, version, entry["org_id"], entry["kid"], _b64u_dec(entry["wrapped_key"]), entry["alg"])


def _authenticated_public_key(key: object, org_id: str) -> RSAPublicKey:
    """Clé publique d'une `VerifiedKey` de l'annuaire, empreinte recoupée, RSA 3072."""
    if not isinstance(key, VerifiedKey) or key.org_id != org_id:
        raise EnvelopeError("VALIDATION_FAILED", "clé non authentifiée par l'annuaire")
    public = key.public_key
    if not isinstance(public, RSAPublicKey) or public.key_size != RSA_BITS:
        raise EnvelopeError("VALIDATION_FAILED", "clé RSA 3072 authentifiée attendue")
    if not hmac.compare_digest(fingerprint(public), key.fingerprint_sha256):
        raise EnvelopeError("VALIDATION_FAILED", "empreinte de clé différente de celle de l'annuaire")
    if not KID.fullmatch(key.kid or ""):
        raise EnvelopeError("VALIDATION_FAILED", "version de clé invalide")
    return public


def wrap_for_draft(content_key: packets.ContentKey, context: packets.PacketContext, *,
                   draft_recipients: list[str] | tuple[str, ...], recipient_keys: dict[str, VerifiedKey],
                   producer_key: VerifiedKey) -> list[Envelope]:
    """Une enveloppe par destinataire du brouillon + celle du producteur, ou aucune (refus)."""
    if not isinstance(content_key, packets.ContentKey):
        raise EnvelopeError("VALIDATION_FAILED", "clé de contenu en mémoire attendue")
    recipients = list(draft_recipients or [])
    if not 1 <= len(recipients) <= MAX_RECIPIENTS or len(set(recipients)) != len(recipients):
        raise EnvelopeError("VALIDATION_FAILED", f"1 à {MAX_RECIPIENTS} destinataires distincts attendus")
    if any(not isinstance(r, str) or not ORG_ID.fullmatch(r) for r in recipients):
        raise EnvelopeError("VALIDATION_FAILED", "destinataire : org_id bytes32 attendu")
    if context.producer_org_id in recipients:
        raise EnvelopeError("VALIDATION_FAILED", "le producteur ne peut pas être destinataire")
    extra = set(recipient_keys) - set(recipients)
    if extra:
        raise EnvelopeError("VALIDATION_FAILED", "clé fournie pour une organisation absente du brouillon")
    missing = [r for r in recipients if r not in recipient_keys]
    if missing:
        raise EnvelopeError("VALIDATION_FAILED", "destinataire du brouillon sans clé vérifiée")
    # Toutes les clés sont contrôlées avant le premier enveloppement : un refus ne laisse rien derrière lui.
    targets = [(context.producer_org_id, producer_key, _authenticated_public_key(producer_key, context.producer_org_id))]
    targets += [(r, recipient_keys[r], _authenticated_public_key(recipient_keys[r], r)) for r in recipients]
    material = content_key.material()
    out = []
    for org_id, verified, public in targets:
        wrapped = public.encrypt(material, _oaep(label(context.publication_id, context.version, org_id)))
        out.append(Envelope(context.publication_id, context.version, org_id, verified.kid, wrapped))
    return out


class KeyRing:
    """Clés privées RSA de l'organisation, par `kid` ; les anciennes versions restent disponibles."""

    def __init__(self, org_id: str, keys: dict[str, RSAPrivateKey]) -> None:
        if not isinstance(org_id, str) or not ORG_ID.fullmatch(org_id):
            raise EnvelopeError("VALIDATION_FAILED", "org_id bytes32 attendu")
        for kid, key in keys.items():
            if not KID.fullmatch(kid) or not isinstance(key, RSAPrivateKey) or key.key_size != RSA_BITS:
                raise EnvelopeError("VALIDATION_FAILED", "trousseau : clés RSA 3072 nommées par kid attendues")
        self.org_id = org_id
        self._keys = dict(keys)

    def __repr__(self) -> str:
        return f"KeyRing(org_id={self.org_id[:10]}…, kids={sorted(self._keys)})"

    @property
    def kids(self) -> list[str]:
        return sorted(self._keys)

    @classmethod
    def from_directory(cls, org_id: str, directory: Path) -> "KeyRing":
        """Charge `<kid>.pem` (PKCS#8, non chiffré, monté en lecture seule par les secrets locaux)."""
        keys = {}
        for path in sorted(Path(directory).glob("*.pem")):
            kid = path.stem
            if not KID.fullmatch(kid):
                continue
            try:
                key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            except (OSError, ValueError, TypeError):
                raise EnvelopeError("INTERNAL", "clé privée de chiffrement illisible") from None
            keys[kid] = key
        if not keys:
            raise EnvelopeError("INTERNAL", "aucune clé privée de chiffrement disponible")
        return cls(org_id, keys)

    def unwrap(self, envelope: Envelope) -> packets.ContentKey:
        """Rend la clé du paquet ou lève DECRYPT_FAILED (même message pour toutes les causes)."""
        if not isinstance(envelope, Envelope):
            raise EnvelopeError("DECRYPT_FAILED", "enveloppe inutilisable")
        key = self._keys.get(envelope.kid)
        if envelope.org_id != self.org_id or key is None:
            raise EnvelopeError("DECRYPT_FAILED", "enveloppe inutilisable")
        try:
            material = key.decrypt(bytes(envelope.wrapped_key),
                                   _oaep(label(envelope.publication_id, envelope.version, envelope.org_id)))
        except ValueError:
            raise EnvelopeError("DECRYPT_FAILED", "enveloppe inutilisable") from None
        if len(material) != packets.KEY_LEN:
            raise EnvelopeError("DECRYPT_FAILED", "enveloppe inutilisable")
        return packets.ContentKey(material)


def store_sealed(store, sealed: packets.SealedPacket, envelopes: list[Envelope]):
    """Stocke le paquet et ses enveloppes (avec leur `kid`) ; refuse un mélange de contextes."""
    ctx = sealed.context
    by_org = {}
    for env in envelopes:
        if not isinstance(env, Envelope) or (env.publication_id, env.version) != (ctx.publication_id, ctx.version):
            raise EnvelopeError("VALIDATION_FAILED", "enveloppe d'une autre publication ou version")
        if env.org_id in by_org:
            raise EnvelopeError("VALIDATION_FAILED", "deux enveloppes pour la même organisation")
        by_org[env.org_id] = env
    if ctx.producer_org_id not in by_org:
        raise EnvelopeError("VALIDATION_FAILED", "enveloppe du producteur manquante")
    return store.put(ctx.publication_id, ctx.version, sealed.blob, sha256=sealed.ciphertext_sha256,
                     envelopes={o: bytes(e.wrapped_key) for o, e in by_org.items()},
                     envelope_kids={o: e.kid for o, e in by_org.items()})


def load_envelope(store, publication_id: str, version: int, org_id: str) -> Envelope:
    """Relit l'enveloppe d'une organisation (et seulement la sienne) avec sa version de clé."""
    kid, wrapped = store.get_envelope_ref(publication_id, version, org_id)
    if kid is None:
        raise EnvelopeError("DECRYPT_FAILED", "enveloppe sans version de clé : inutilisable")
    return Envelope(publication_id, version, org_id, kid, wrapped)
