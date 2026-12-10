"""Stockage privé et atomique des paquets CTI1 (SCRUM-33 / US-024).

Disposition, sous le volume privé du service (`DATA_DIR/packets`, jamais monté ailleurs) :

    packets/<publication_id>/<version>/packet.cti1   octets exacts du paquet
    packets/<publication_id>/<version>/meta.json     empreinte, taille, état, enveloppes
    tmp/<aléa>/                                      préparation d'une écriture (jamais lue)

Une version n'existe que si son répertoire final existe : il n'apparaît que par **renommage
atomique** d'un répertoire de préparation complet (fichiers écrits puis synchronisés). Une
écriture interrompue ne laisse qu'un répertoire `tmp/`, invisible et nettoyé au démarrage.

Interface interne (aucune route HTTP : le contrat n'en définit pas, et aucun fichier n'est
servi directement) : `put`, `get`, `get_envelope`, `confirm`, `delete`, `recover`.
Seuls des identifiants validés (bytes32, version 1–65535) composent un chemin.

Les enveloppes de clé sont des octets opaques : leur production (RSA-OAEP, US-023) n'existe pas
encore ; les tests utilisent des données de test.
"""
from __future__ import annotations

import base64
import errno
import hmac
import json
import os
import re
import shutil
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from app import packets

FORMAT = "ztc-packet-store/1"
BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
SHA256_REF = re.compile(r"^0x[0-9a-f]{64}$")
VERSION_DIR = re.compile(r"^[1-9][0-9]{0,4}$")
KID = re.compile(r"^[a-z0-9-]{3,64}$")  # même forme que directory.KID (version de clé publique)
MAX_ENVELOPES = 33           # 32 destinataires au plus (contrat) + le producteur
MAX_ENVELOPE_BYTES = 4096    # une enveloppe RSA-3072 fait 384 octets
PACKET_FILE, META_FILE = "packet.cti1", "meta.json"
STATES = ("stored", "confirmed")


class StorageError(Exception):
    """Refus explicite, avec un code du contrat ; message sans contenu ni chemin absolu."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class StoredPacket:
    publication_id: str
    version: int
    sha256: str
    size: int
    state: str
    stored_at: str
    confirmed_at: str | None
    recipients: tuple[str, ...]
    blob: bytes = field(repr=False)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _publication(value) -> str:
    if not isinstance(value, str) or not BYTES32.fullmatch(value):
        raise StorageError("VALIDATION_FAILED", "publication_id : bytes32 minuscule attendu")
    return value


def _version(value) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise StorageError("VALIDATION_FAILED", "version : entier de 1 à 65535 attendu")
    return value


def _org(value) -> str:
    if not isinstance(value, str) or not BYTES32.fullmatch(value):
        raise StorageError("VALIDATION_FAILED", "org_id d'enveloppe : bytes32 minuscule attendu")
    return value


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":  # Windows : pas de fsync de répertoire ; le renommage reste atomique
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file(path: Path, data: bytes) -> None:
    with open(path, "xb") as handle:  # x : jamais d'écrasement
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


class PacketStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.packets = self.root / "packets"
        self.tmp = self.root / "tmp"
        for directory in (self.root, self.packets, self.tmp):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if directory.is_symlink():
                raise StorageError("INTERNAL", "répertoire de stockage remplacé par un lien : refusé")
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ chemins sûrs
    def _version_dir(self, publication_id: str, version: int) -> Path:
        path = self.packets / _publication(publication_id) / str(_version(version))
        resolved = path.resolve()
        if not resolved.is_relative_to(self.packets) or path.is_symlink() or path.parent.is_symlink():
            raise StorageError("VALIDATION_FAILED", "chemin hors du stockage privé : refusé")
        return path

    # ------------------------------------------------------------------ écriture
    def put(self, publication_id: str, version: int, blob: bytes, *, sha256: str,
            envelopes: dict[str, bytes], envelope_kids: dict[str, str] | None = None) -> StoredPacket:
        """Stocke un paquet de façon atomique. Reprise identique = même résultat ; contenu
        différent pour une version existante = CONFLICT, sans jamais écraser."""
        final = self._version_dir(publication_id, version)
        if not isinstance(blob, (bytes, bytearray)):
            raise StorageError("VALIDATION_FAILED", "paquet binaire attendu")
        blob = bytes(blob)
        try:
            packets.check_format(blob)
        except packets.PacketError as exc:
            raise StorageError(exc.code, exc.message) from None
        if not isinstance(sha256, str) or not SHA256_REF.fullmatch(sha256):
            raise StorageError("VALIDATION_FAILED", "empreinte : 0x + 64 hexadécimaux attendus")
        if not hmac.compare_digest(packets.fingerprint(blob), sha256):
            raise StorageError("HASH_MISMATCH", "empreinte différente des octets fournis")
        encoded = self._encode_envelopes(envelopes)
        kids = self._encode_kids(envelope_kids, encoded)

        with self._lock:
            if final.exists():
                existing = self._read(publication_id, version, final)
                old = self._read_meta(final)
                if existing.sha256 == sha256 and old["envelopes"] == encoded and old.get("envelope_kids") == kids:
                    return existing  # reprise identique
                raise StorageError("CONFLICT", "version déjà stockée avec un autre contenu : rien n'est écrasé")
            staging = self.tmp / uuid.uuid4().hex
            meta = {"format": FORMAT, "publication_id": publication_id, "version": version, "sha256": sha256,
                    "size": len(blob), "state": "stored", "stored_at": _now(), "confirmed_at": None,
                    "envelopes": encoded}
            if kids is not None:
                meta["envelope_kids"] = kids  # US-023 : version de clé publique de chaque enveloppe
            try:
                staging.mkdir(mode=0o700)
                _write_file(staging / PACKET_FILE, blob)
                _write_file(staging / META_FILE, json.dumps(meta, sort_keys=True, indent=1).encode("utf-8"))
                _fsync_dir(staging)
                final.parent.mkdir(mode=0o700, exist_ok=True)
                os.rename(staging, final)  # atomique ; échoue si la version existe déjà
                _fsync_dir(final.parent)
            except OSError as exc:
                shutil.rmtree(staging, ignore_errors=True)
                if exc.errno in (errno.ENOSPC, errno.EDQUOT):
                    raise StorageError("INTERNAL", "espace disque insuffisant : paquet non stocké") from None
                if final.exists():
                    raise StorageError("CONFLICT", "version stockée en parallèle : rien n'est écrasé") from None
                raise StorageError("INTERNAL", "écriture du paquet impossible : rien n'est stocké") from None
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
        return self._read(publication_id, version, final)

    def _encode_envelopes(self, envelopes) -> dict[str, str]:
        if not isinstance(envelopes, dict) or not 1 <= len(envelopes) <= MAX_ENVELOPES:
            raise StorageError("VALIDATION_FAILED", f"enveloppes : 1 à {MAX_ENVELOPES} attendues")
        out = {}
        for org_id, wrapped in envelopes.items():
            _org(org_id)
            if not isinstance(wrapped, (bytes, bytearray)) or not 1 <= len(wrapped) <= MAX_ENVELOPE_BYTES:
                raise StorageError("VALIDATION_FAILED", "enveloppe : 1 à 4096 octets attendus")
            out[org_id] = base64.b64encode(bytes(wrapped)).decode("ascii")
        return dict(sorted(out.items()))

    @staticmethod
    def _encode_kids(kids, encoded: dict[str, str]) -> dict[str, str] | None:
        if kids is None:
            return None
        if not isinstance(kids, dict) or set(kids) != set(encoded):
            raise StorageError("VALIDATION_FAILED", "une version de clé par enveloppe attendue")
        for kid in kids.values():
            if not isinstance(kid, str) or not KID.fullmatch(kid):
                raise StorageError("VALIDATION_FAILED", "version de clé (kid) invalide")
        return dict(sorted(kids.items()))

    # ------------------------------------------------------------------ lecture
    def _read_meta(self, directory: Path) -> dict:
        try:
            meta = json.loads((directory / META_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise StorageError("PACKAGE_UNAVAILABLE", "métadonnées du paquet illisibles") from None
        if meta.get("format") != FORMAT or meta.get("state") not in STATES:
            raise StorageError("PACKAGE_UNAVAILABLE", "métadonnées du paquet non reconnues")
        return meta

    def _read(self, publication_id: str, version: int, directory: Path) -> StoredPacket:
        meta = self._read_meta(directory)
        try:
            blob = (directory / PACKET_FILE).read_bytes()
        except OSError:
            raise StorageError("PACKAGE_UNAVAILABLE", "fichier du paquet absent") from None
        if len(blob) != meta["size"] or not hmac.compare_digest(packets.fingerprint(blob), meta["sha256"]):
            raise StorageError("HASH_MISMATCH", "paquet stocké altéré : empreinte ou taille différente")
        if (meta["publication_id"], meta["version"]) != (publication_id, version):
            raise StorageError("PACKAGE_UNAVAILABLE", "métadonnées d'une autre version")
        return StoredPacket(publication_id, version, meta["sha256"], meta["size"], meta["state"], meta["stored_at"],
                            meta["confirmed_at"], tuple(meta["envelopes"]), blob)

    def get(self, publication_id: str, version: int) -> StoredPacket:
        directory = self._version_dir(publication_id, version)
        if not directory.is_dir():
            raise StorageError("NOT_FOUND", "paquet inconnu")
        return self._read(publication_id, version, directory)

    def get_envelope(self, publication_id: str, version: int, org_id: str) -> bytes:
        """Ne rend que l'enveloppe de l'organisation demandée (jamais celles des autres)."""
        directory = self._version_dir(publication_id, version)
        if not directory.is_dir():
            raise StorageError("NOT_FOUND", "paquet inconnu")
        envelopes = self._read_meta(directory)["envelopes"]
        if _org(org_id) not in envelopes:
            raise StorageError("ACCESS_DENIED", "aucune enveloppe pour cette organisation")
        return base64.b64decode(envelopes[org_id])

    def get_envelope_ref(self, publication_id: str, version: int, org_id: str) -> tuple[str | None, bytes]:
        """Enveloppe de l'organisation demandée et sa version de clé (`None` si non enregistrée)."""
        wrapped = self.get_envelope(publication_id, version, org_id)
        kids = self._read_meta(self._version_dir(publication_id, version)).get("envelope_kids") or {}
        return kids.get(org_id), wrapped

    def versions(self, publication_id: str) -> list[int]:
        directory = self.packets / _publication(publication_id)
        if not directory.is_dir():
            return []
        return sorted(int(p.name) for p in directory.iterdir() if p.is_dir() and VERSION_DIR.fullmatch(p.name))

    # ------------------------------------------------------------------ cycle
    def confirm(self, publication_id: str, version: int) -> StoredPacket:
        """Marque la version confirmée (après confirmation on-chain) : elle ne sera plus ni
        remplacée ni supprimée. Écriture atomique des métadonnées (fichier temporaire + rename)."""
        directory = self._version_dir(publication_id, version)
        with self._lock:
            current = self.get(publication_id, version)
            if current.state == "confirmed":
                return current
            meta = self._read_meta(directory)
            meta.update(state="confirmed", confirmed_at=_now())
            temp = directory / f".{META_FILE}.{uuid.uuid4().hex}"
            try:
                _write_file(temp, json.dumps(meta, sort_keys=True, indent=1).encode("utf-8"))
                os.replace(temp, directory / META_FILE)
                _fsync_dir(directory)
            except OSError:
                temp.unlink(missing_ok=True)
                raise StorageError("INTERNAL", "confirmation non enregistrée : état inchangé") from None
        return self.get(publication_id, version)

    def delete(self, publication_id: str, version: int) -> None:
        """Supprime une version **non confirmée** (abandon avant transaction)."""
        directory = self._version_dir(publication_id, version)
        with self._lock:
            if self.get(publication_id, version).state == "confirmed":
                raise StorageError("CONFLICT", "version confirmée : suppression refusée")
            trash = self.tmp / f"del-{uuid.uuid4().hex}"
            os.rename(directory, trash)  # invisible d'abord, puis effacé
            shutil.rmtree(trash, ignore_errors=True)

    def recover(self) -> int:
        """Au démarrage : efface les écritures interrompues (jamais déclarées disponibles)."""
        removed = 0
        for leftover in self.tmp.iterdir():
            shutil.rmtree(leftover, ignore_errors=True) if leftover.is_dir() else leftover.unlink(missing_ok=True)
            removed += 1
        return removed
