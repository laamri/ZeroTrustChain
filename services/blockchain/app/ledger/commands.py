"""Commandes acceptées par POST /internal/chain/transactions (blockchain.openapi.yaml, oneOf).

Validation stricte : champs inconnus refusés, formats bytes32 / adresse / version du contrat.
publish et withdraw sont envoyées au vrai PublicationRegistry (SCRUM-21 / US-011) ; assess est
validée mais jamais envoyée : US-011 ne définit aucune fonction d'évaluation.
"""
from __future__ import annotations

import hashlib
import json
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

Bytes32 = Annotated[str, Field(pattern=r"^0x[0-9a-f]{64}$")]
Address = Annotated[str, Field(pattern=r"^0x[0-9a-fA-F]{40}$")]
Version = Annotated[int, Field(ge=1, le=65535)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Publish(_Strict):
    action: Literal["publish"]
    publication_id: Bytes32
    version: Version
    previous_version: int | None = None
    ciphertext_hash: Bytes32
    recipients: Annotated[list[Bytes32], Field(min_length=1, max_length=32)]


class Withdraw(_Strict):
    action: Literal["withdraw"]
    publication_id: Bytes32
    version: Version


class UpdateRecipients(_Strict):
    action: Literal["update_recipients"]
    publication_id: Bytes32
    version: Version
    recipients: Annotated[list[Bytes32], Field(min_length=1, max_length=32)]


class Assess(_Strict):
    action: Literal["assess"]
    publication_id: Bytes32
    version: Version
    verdict: Literal["corroborated", "plausible", "doubtful", "false_positive"]
    confidence: Annotated[int, Field(ge=0, le=100)]
    justification_sha256: Bytes32


class OrgCommand(_Strict):
    action: Literal["register_org", "suspend_org", "reactivate_org"]
    org_id: Bytes32
    account: Address | None = None


Command = Annotated[Union[Publish, Withdraw, UpdateRecipients, Assess, OrgCommand], Field(discriminator="action")]
COMMAND = TypeAdapter(Command)

ORG_ACTIONS = {"register_org": "registerOrganization", "suspend_org": "suspendOrganization",
               "reactivate_org": "reactivateOrganization"}
# US-063 : codes de l'énumération ConsortiumGovernance.Action (None = 0).
CONSORTIUM_ACTIONS = {"register_org": 1, "suspend_org": 2, "reactivate_org": 3}
# US-043 : codes de l'énumération AssessmentRegistry.Verdict (None = 0) ; mêmes valeurs que assessment.schema.json.
VERDICTS = {"corroborated": 1, "plausible": 2, "doubtful": 3, "false_positive": 4}
VERDICT_NAMES = {code: name for name, code in VERDICTS.items()}
PUBLICATION_ACTIONS = frozenset({"publish", "withdraw", "update_recipients", "assess"})
# Appelant autorisé par action (en plus des x-roles de la route) : la gouvernance n'est
# accessible qu'au service d'administration, les publications qu'au service de partage.
ACTION_CALLERS = {**{a: "service:admin" for a in ORG_ACTIONS}, **{a: "service:sharing" for a in PUBLICATION_ACTIONS}}


def check_publish_versions(command: Publish) -> None:
    """Version 1 : aucune version précédente ; version n > 1 : version précédente n - 1.

    Le contrat calcule lui-même le numéro (publishV1 / publishNextVersion) : une incohérence est
    refusée ici, avant tout envoi, pour que la version confirmée soit celle demandée.
    """
    from ztc_auth import ProblemError

    expected = None if command.version == 1 else command.version - 1
    if command.previous_version != expected:
        want = "absente (null)" if expected is None else str(expected)
        raise ProblemError("VALIDATION_FAILED", "Version précédente incohérente avec la version publiée.",
                           errors=[{"pointer": "/previous_version", "message": f"attendue : {want}"}])


def request_hash(body: dict) -> str:
    """Empreinte canonique du corps : une reprise avec un corps différent est un conflit."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
