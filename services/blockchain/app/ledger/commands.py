"""Commandes acceptées par POST /internal/chain/transactions (blockchain.openapi.yaml, oneOf).

Validation stricte : champs inconnus refusés, formats bytes32 / adresse / version du contrat.
Les commandes de publication sont validées ici mais ne peuvent pas être envoyées tant que
PublicationRegistry (SCRUM-21 / US-011) n'est pas livré.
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


class Assess(_Strict):
    action: Literal["assess"]
    publication_id: Bytes32
    version: Version
    verdict: str
    confidence: int
    justification_sha256: Bytes32


class OrgCommand(_Strict):
    action: Literal["register_org", "suspend_org", "reactivate_org"]
    org_id: Bytes32
    account: Address | None = None


Command = Annotated[Union[Publish, Withdraw, Assess, OrgCommand], Field(discriminator="action")]
COMMAND = TypeAdapter(Command)

ORG_ACTIONS = {"register_org": "registerOrganization", "suspend_org": "suspendOrganization",
               "reactivate_org": "reactivateOrganization"}
PUBLICATION_ACTIONS = frozenset({"publish", "withdraw", "assess"})
# Appelant autorisé par action (en plus des x-roles de la route) : la gouvernance n'est
# accessible qu'au service d'administration, les publications qu'au service de partage.
ACTION_CALLERS = {**{a: "service:admin" for a in ORG_ACTIONS}, **{a: "service:sharing" for a in PUBLICATION_ACTIONS}}


def request_hash(body: dict) -> str:
    """Empreinte canonique du corps : une reprise avec un corps différent est un conflit."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
