"""Lectures du registre de référence (SCRUM-34 / US-025).

- `proof(publication_id, version)` : auteur, compte, empreinte, version, précédente, statut, droits
  courants, horodatage du bloc et transaction (`tx`) de la version, plus `withdrawn_tx` si retirée ;
- `history(publication_id)` : toutes les versions confirmées (les évaluations viendront avec US-043) ;
- `org_status(org_id)` : statut **courant** d'une organisation (actif / suspendu) et son compte.

Règles (critères d'acceptation) :
- seul l'état **inclus dans un bloc** est lu (`call()` sur le dernier bloc, journaux d'événements) : une
  transaction en attente n'existe pas encore pour le registre et n'est jamais présentée comme une preuve ;
- publication ou version inconnue → `NOT_FOUND` ; nœud injoignable, chaîne incompatible, réponse
  incohérente ou journal de transaction introuvable → `CHAIN_UNREACHABLE`. Aucune erreur n'est convertie
  en réponse positive (autorisation implicite) ni en faux retrait : l'appelant échoue de façon fermée ;
- rien d'autre que les métadonnées publiques du registre n'est renvoyé (ni clé, ni contenu CTI).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError
from ztc_auth import ProblemError

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")
PUBLICATION_STATUS = {1: "active", 2: "withdrawn"}   # 0 = Unknown
ORG_STATUS = {1: "active", 2: "suspended"}           # 0 = Unknown
from app.ledger.commands import VERDICT_NAMES  # noqa: E402

NOT_FOUND_ERRORS = {"PublicationNotFound", "PublicationVersionNotFound"}


def _bytes32(value: str, pointer: str) -> bytes:
    if not isinstance(value, str) or not BYTES32.fullmatch(value):
        raise ProblemError("VALIDATION_FAILED", "Identifiant bytes32 attendu (0x + 64 hexadécimaux minuscules).",
                           errors=[{"pointer": pointer, "message": "bytes32 minuscule attendu"}])
    return bytes.fromhex(value[2:])


def _version(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ProblemError("VALIDATION_FAILED", "Version : entier de 1 à 65535.",
                           errors=[{"pointer": "/version", "message": "1 à 65535"}])
    return value


def _hex32(value) -> str:
    raw = bytes(value)
    if len(raw) != 32:
        raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.")
    return "0x" + raw.hex()


def _timestamp(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat().replace("+00:00", "Z")


class RegistryReader:
    """Lecture seule ; s'appuie sur le manifeste et le nœud déjà vérifiés par le `Ledger`."""

    def __init__(self, ledger) -> None:
        self.ledger = ledger

    # ------------------------------------------------------------------ accès au registre
    def _registry(self, name: str):
        contract = self.ledger._contract(name)       # CHAIN_UNREACHABLE si manifeste absent / contrat simulé
        self.ledger._require_chain_id()              # CHAIN_UNREACHABLE si autre chaîne
        return contract

    def _from_block(self, name: str) -> int:
        entry = (self.ledger.manifest or {}).get("contracts", {}).get(name, {})
        block = entry.get("block_number", 0)
        return block if isinstance(block, int) and block >= 0 else 0

    def _error_name(self, exc: Exception) -> str | None:
        data = getattr(exc, "data", None)
        if isinstance(data, str) and data[:10].lower() in self.ledger._errors:
            return self.ledger._errors[data[:10].lower()]
        return None

    def _call(self, fn, *, not_found: set[str] = frozenset()):
        try:
            return fn.call()
        except (ContractCustomError, ContractLogicError) as exc:
            if self._error_name(exc) in not_found:
                raise ProblemError("NOT_FOUND", "Aucune preuve confirmée pour cette référence.") from None
            raise ProblemError("CHAIN_UNREACHABLE", "Lecture du registre refusée : aucune décision possible.") from None
        except ProblemError:
            raise
        except Exception:  # noqa: BLE001 - nœud injoignable : pas de détail réseau
            raise ProblemError("CHAIN_UNREACHABLE", "Nœud du registre injoignable.") from None

    def _logs(self, event, from_block: int, **filters) -> list:
        try:
            return list(event.get_logs(argument_filters=filters, from_block=from_block))
        except Exception:  # noqa: BLE001
            raise ProblemError("CHAIN_UNREACHABLE", "Journal du registre illisible.") from None

    def _tx_ref(self, log) -> dict:
        try:
            block = int(log["blockNumber"])
            tx_hash = Web3.to_hex(log["transactionHash"])
            seconds = int(self.ledger.w3.eth.get_block(block)["timestamp"])
        except Exception:  # noqa: BLE001
            raise ProblemError("CHAIN_UNREACHABLE", "Référence de transaction illisible.") from None
        if not BYTES32.fullmatch(tx_hash):
            raise ProblemError("CHAIN_UNREACHABLE", "Référence de transaction incohérente.")
        return {"tx_hash": tx_hash, "block_number": block, "confirmed_at": _timestamp(seconds)}

    # ------------------------------------------------------------------ preuves
    def proof(self, publication_id: str, version: int) -> dict:
        pub = _bytes32(publication_id, "/publication_id")
        version = _version(version)
        registry = self._registry("PublicationRegistry")
        return self._proof(registry, pub, version)

    def _proof(self, registry, pub: bytes, version: int) -> dict:
        row = self._call(registry.functions.getVersion(pub, version), not_found=NOT_FOUND_ERRORS)
        try:
            author_org, author_account, digest, recorded_version, previous, status, recipients, recorded_at = row
        except (TypeError, ValueError):
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.") from None
        if int(status) == 0 or int(recorded_version) == 0:
            raise ProblemError("NOT_FOUND", "Aucune preuve confirmée pour cette référence.")
        if int(recorded_version) != version or int(status) not in PUBLICATION_STATUS:
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.")
        from_block = self._from_block("PublicationRegistry")
        published = self._logs(registry.events.PublicationVersionPublished, from_block,
                               publicationId=pub, version=version)
        if len(published) != 1:  # une version confirmée a exactement un journal de publication
            raise ProblemError("CHAIN_UNREACHABLE", "Transaction de la version introuvable dans le registre.")
        proof = {
            "publication_id": "0x" + pub.hex(),
            "version": version,
            "previous_version": int(previous) or None,
            "author_org_id": _hex32(author_org),
            "author_account": Web3.to_checksum_address(author_account),
            "ciphertext_hash": _hex32(digest),
            "recipients": [_hex32(r) for r in recipients],
            "status": PUBLICATION_STATUS[int(status)],
            "tx": self._tx_ref(published[0]),
            "recorded_at": _timestamp(recorded_at),
        }
        if proof["status"] == "withdrawn":
            withdrawn = self._logs(registry.events.PublicationWithdrawn, from_block, publicationId=pub)
            if len(withdrawn) != 1:  # retrait affiché seulement avec sa transaction
                raise ProblemError("CHAIN_UNREACHABLE", "Transaction de retrait introuvable dans le registre.")
            proof["withdrawn_tx"] = self._tx_ref(withdrawn[0])
        return proof

    def history(self, publication_id: str) -> dict:
        pub = _bytes32(publication_id, "/publication_id")
        registry = self._registry("PublicationRegistry")
        latest = int(self._call(registry.functions.latestVersion(pub), not_found=NOT_FOUND_ERRORS))
        if latest == 0:
            raise ProblemError("NOT_FOUND", "Aucune preuve confirmée pour cette référence.")
        versions = [self._proof(registry, pub, v) for v in range(1, latest + 1)]
        return {"versions": versions, "assessments": self._assessments(pub, latest)}

    def _assessments(self, pub: bytes, latest: int) -> list[dict]:
        """US-043 : avis attribués lus dans AssessmentRegistry ; socle sans ce registre → liste vide.

        Un avis n'est jamais une preuve de véracité : il est renvoyé tel quel (organisation, verdict borné,
        confiance, empreinte de justification), sans agrégat présenté comme un verdict du consortium.
        """
        if "AssessmentRegistry" not in ((self.ledger.manifest or {}).get("contracts") or {}):
            return []
        items = []
        for version in range(1, latest + 1):
            items.extend(self._assessment_version(pub, version))
        return items

    def _assessment_version(self, pub: bytes, version: int) -> list[dict]:
        contract = self._registry("AssessmentRegistry")
        rows = self._call(contract.functions.assessmentsOf(pub, version))
        try:
            if not isinstance(rows, (tuple, list)) or len(rows) > 33:
                raise ValueError("bounds")
            items, seen = [], set()
            for org, _account, verdict, confidence, justification, recorded_at in rows:
                org_id = _hex32(org)
                if int(verdict) not in VERDICT_NAMES or not 0 <= int(confidence) <= 100 or org_id in seen:
                    raise ValueError("assessment")
                seen.add(org_id)
                items.append({"publication_id": "0x" + pub.hex(), "version": version, "assessor_org_id": org_id,
                              "verdict": VERDICT_NAMES[int(verdict)], "confidence": int(confidence),
                              "justification_sha256": _hex32(justification), "created_at": _timestamp(recorded_at)})
            return items
        except (TypeError, ValueError, OverflowError, OSError):
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.") from None

    def assessments(self, publication_id: str, version: int) -> dict:
        """US-045: bounded confirmed opinions for exactly one existing version, independent of the index."""
        pub, number = _bytes32(publication_id, "/publication_id"), _version(version)
        self.proof(publication_id, number)  # unknown version is never presented as an empty list
        return {"publication_id": publication_id, "version": number,
                "assessments": self._assessment_version(pub, number)}

    # ------------------------------------------------------------------ organisations
    def org_status(self, org_id: str) -> dict:
        org = _bytes32(org_id, "/org_id")
        registry = self._registry("OrganizationRegistry")
        row = self._call(registry.functions.getOrganization(org), not_found={"OrganizationNotFound"})
        try:
            account, status = row
        except (TypeError, ValueError):
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.") from None
        if int(status) == 0:
            raise ProblemError("NOT_FOUND", "Organisation inconnue du registre.")
        if int(status) not in ORG_STATUS:
            raise ProblemError("CHAIN_UNREACHABLE", "Réponse du registre incohérente.")
        return {"org_id": "0x" + org.hex(), "status": ORG_STATUS[int(status)],
                "account": Web3.to_checksum_address(account)}
