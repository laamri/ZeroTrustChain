"""US-038: correct a producer's latest confirmed version using the existing draft pipeline."""
from __future__ import annotations

import re

from ztc_auth import ProblemError

BYTES32 = re.compile(r"^0x[0-9a-f]{64}$")


def reference(publication_id: str, version: str) -> tuple[str, int]:
    if not BYTES32.fullmatch(publication_id or ""):
        raise ProblemError("VALIDATION_FAILED", "Identifiant de publication invalide.")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", version or "") or int(version) > 65535:
        raise ProblemError("VALIDATION_FAILED", "Version attendue : 1 à 65535.")
    return publication_id, int(version)


class Corrections:
    def __init__(self, drafts, chain, *, org_id: str):
        self.drafts, self.chain, self.org_id = drafts, chain, org_id

    def context(self, pub: str, version: int) -> dict:
        proof = self.chain.proof(pub, version)
        if (not isinstance(proof, dict) or proof.get("publication_id") != pub
                or proof.get("version") != version or proof.get("status") not in ("active", "withdrawn")
                or not isinstance(proof.get("recipients"), list) or not 1 <= len(proof["recipients"]) <= 32
                or any(not isinstance(org, str) or not BYTES32.fullmatch(org) for org in proof["recipients"])
                or len(set(proof["recipients"])) != len(proof["recipients"])):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve illisible : aucune correction préparée.")
        if proof.get("author_org_id") != self.org_id:
            raise ProblemError("ACCESS_DENIED", "Seule l'organisation productrice peut corriger sa publication.")
        if proof["status"] != "active":
            raise ProblemError("CONFLICT", "Publication retirée : correction impossible.")
        if version == 65535:
            raise ProblemError("CONFLICT", "Nombre maximal de versions atteint.")
        # Versions contiguës imposées par le contrat : l'existence de v+1 suffit pour refuser une base périmée.
        try:
            self.chain.proof(pub, version + 1)
        except ProblemError as exc:
            if exc.code != "NOT_FOUND":
                raise
        else:
            raise ProblemError("CONFLICT", "Une version plus récente est confirmée : actualisez la chronologie.")
        original = self.drafts.by_version(pub, version)
        if original is None:
            raise ProblemError("NOT_FOUND", "Événement source introuvable dans les publications locales.")
        result = {"previous": {"publication_id": pub, "version": version}, "next_version": version + 1,
                  "source_event_uuid": original["source_event_uuid"],
                  "selected_attribute_uuids": original["selected_attribute_uuids"],
                  "include_tags": original["include_tags"], "include_attack": original["include_attack"],
                  "recipients": proof["recipients"]}
        existing = self.drafts.by_version(pub, version + 1)
        if existing is not None:
            result["correction"] = existing
        return result

    def check(self, previous: dict, source_event_uuid: str, recipients) -> None:
        context = self.context(previous["publication_id"], previous["version"])
        if source_event_uuid != context["source_event_uuid"]:
            raise ProblemError("VALIDATION_FAILED", "La correction doit reprendre l'événement source de cette publication.",
                               errors=[{"pointer": "/source_event_uuid", "message": "Événement source différent."}])
        if set(recipients) != set(context["recipients"]):
            raise ProblemError("CONFLICT", "Les destinataires diffèrent des droits courants : actualisez et confirmez la liste.")

    def before_submit(self, draft: dict) -> None:
        self.check(draft["previous"], draft["source_event_uuid"], draft["recipients"])
