"""Catalogue des publications accessibles à mon organisation (SCRUM-41 / US-030).

    GET /api/v1/sharing/catalog                                          (listCatalog)
    GET /api/v1/sharing/catalog/{publication_id}/versions/{version}      (getCatalogEntry)

Source : l'index local des événements confirmés (US-027), via le service blockchain de l'organisation
(`listIndexedPublications`, jeton `service:sharing`), pour l'organisation du **jeton** — jamais un paramètre.
L'index ne donne que des candidats : chaque version est **relue dans le registre** (`getProof`) avant d'être
montrée, et n'apparaît que si l'organisation figure parmi ses destinataires **courants**. Rien n'est servi
depuis un cache : un destinataire retiré disparaît à la lecture suivante, et une lecture impossible masque la
version (état `degraded`) au lieu de montrer une donnée ancienne comme autorisée.

Métadonnées du registre uniquement (références, producteur, version, date, statut) ; le contenu ne vient que
de l'API d'échange autorisée (US-029). Le registre lui-même reste lisible par tout nœud du réseau : ce
filtrage est celui de l'application, pas une confidentialité des métadonnées on-chain.
"""
from __future__ import annotations

import logging
import re

from ztc_auth import ProblemError

from app.directory import DirectoryUnavailable, RecipientRejected

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
VERSION = re.compile(r"^[1-9][0-9]{0,4}$")
CURSOR = re.compile(r"^[0-9]{1,6}$")
STATUSES = ("active", "withdrawn")
DEFAULT_LIMIT, MAX_LIMIT = 20, 50
MAX_READS = 200  # lectures de preuves au plus par page : borne le coût d'un filtre très sélectif
log = logging.getLogger("ztc.sharing.catalog")


def _invalid(pointer: str, message: str) -> ProblemError:
    return ProblemError("VALIDATION_FAILED", message, errors=[{"pointer": pointer, "message": message}])


def parse_query(producer: str | None, status: str | None, limit: str | None, cursor: str | None) -> dict:
    if producer is not None and not BYTES32.fullmatch(producer):
        raise _invalid("/producer", "org_id attendu (0x + 64 hexadécimaux minuscules)")
    if status is not None and status not in STATUSES:
        raise _invalid("/status", "active ou withdrawn")
    if limit is None:
        size = DEFAULT_LIMIT
    elif not limit.isdigit() or not 1 <= int(limit) <= MAX_LIMIT:
        raise _invalid("/limit", f"entier de 1 à {MAX_LIMIT}")
    else:
        size = int(limit)
    if cursor is not None and not CURSOR.fullmatch(cursor):
        raise _invalid("/cursor", "curseur invalide")
    return {"producer": producer, "status": status, "limit": size, "offset": int(cursor or 0)}


class Catalog:
    def __init__(self, *, org_id: str, chain, directory):
        self.org_id, self.chain, self.directory = org_id, chain, directory

    def _authorized(self, proof: object, publication_id: str, version: int) -> bool:
        """Version de quelqu'un d'autre, dont mon organisation est destinataire courante."""
        return (isinstance(proof, dict) and proof.get("publication_id") == publication_id
                and proof.get("version") == version and isinstance(proof.get("recipients"), list)
                and self.org_id in proof["recipients"] and proof.get("author_org_id") != self.org_id
                and proof.get("status") in STATUSES)

    def list(self, *, producer: str | None, status: str | None, limit: int, offset: int) -> dict:
        try:
            listing = self.chain.candidates(self.org_id)
        except ProblemError:
            raise ProblemError("CHAIN_UNREACHABLE", "Index du registre indisponible : catalogue non affiché.") from None
        index = listing.get("index") if isinstance(listing.get("index"), dict) else {}
        candidates = [c for c in listing.get("items") or []
                      if isinstance(c, dict) and c.get("author_org_id") != self.org_id
                      and (producer is None or c.get("author_org_id") == producer)]
        items, failures, reads, position = [], 0, 0, offset
        while position < len(candidates) and len(items) < limit and reads < MAX_READS:
            ref = candidates[position]
            position += 1
            reads += 1
            pub, version = str(ref.get("publication_id", "")), ref.get("version")
            if not BYTES32.fullmatch(pub) or not isinstance(version, int):
                failures += 1
                continue
            try:
                proof = self.chain.proof(pub, version)
            except ProblemError as exc:
                if exc.code != "NOT_FOUND":  # registre illisible : masquer, jamais montrer un état ancien
                    failures += 1
                continue
            if not self._authorized(proof, pub, version) or (status is not None and proof["status"] != status):
                continue
            items.append({"publication": proof, "import_state": None})
        if reads and failures == reads and not items:
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : droits illisibles, catalogue non affiché.")
        log.info("catalogue lu candidats=%d lus=%d affiches=%d illisibles=%d", len(candidates), reads, len(items),
                 failures)
        return {"items": items, "next_cursor": str(position) if position < len(candidates) else None,
                "degraded": bool(index.get("degraded")) or failures > 0}

    def entry(self, publication_id: str, version: str) -> dict:
        if not BYTES32.fullmatch(publication_id or "") or not VERSION.fullmatch(version or "") or int(version) > 65535:
            raise ProblemError("NOT_FOUND")
        number = int(version)
        try:
            proof = self.chain.proof(publication_id, number)
        except ProblemError as exc:
            if exc.code == "NOT_FOUND":
                raise ProblemError("NOT_FOUND") from None
            raise ProblemError("CHAIN_UNREACHABLE", "Registre indisponible : droits illisibles.") from None
        if not self._authorized(proof, publication_id, number):
            raise ProblemError("NOT_FOUND")  # même réponse qu'une publication inexistante
        producer = {"org_id": proof["author_org_id"], "display_name": None, "available": True}
        try:
            entry = self.directory.entry(proof["author_org_id"])
            name = entry.get("display_name") if isinstance(entry, dict) else None
            producer["display_name"] = name if isinstance(name, str) else None
        except RecipientRejected:
            producer["available"] = False
        except DirectoryUnavailable:
            producer["available"] = False
        return {"publication": proof, "import_state": None, "producer": producer}
