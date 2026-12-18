"""US-045: confirmed opinions and authenticated access to protected justifications.

No score/majority verdict. Public metadata comes from the version-specific registry read;
plaintext is returned only after current access, hash, envelope, AEAD and context checks.
"""
from __future__ import annotations

import hmac
import json

from ztc_auth import ProblemError
from app import assessments, envelopes, packets, schemas
from app.catalog import VERSION
from app.directory import DirectoryUnavailable, RecipientRejected
from app.receptions import MAX_ENVELOPE_BYTES, Rejected

BASE = "/api/v1/sharing/publications/{publication_id}/versions/{version}/assessments"
MAX_JUSTIFICATION_PACKET = 24 * 1024  # 4,000 Unicode code points plus authenticated context/JSON


class AssessmentView:
    def __init__(self, *, org_id, chain, directory, client, keyring, own):
        self.org_id, self.chain, self.directory = org_id, chain, directory
        self.client, self.keyring, self.own = client, keyring, own

    @staticmethod
    def reference(pub, version):
        if (not isinstance(pub, str) or not packets.BYTES32.fullmatch(pub)
                or not VERSION.fullmatch(str(version)) or int(version) > 65535):
            raise ProblemError("VALIDATION_FAILED", "Référence de version invalide.")
        return pub, int(version)

    def _proof(self, pub, version, *, detail=False):
        proof = self.chain.proof(pub, version)
        if (schemas.errors("publication.schema.json", proof) or proof.get("publication_id") != pub
                or proof.get("version") != version):
            raise ProblemError("CHAIN_UNREACHABLE", "Preuve de version incohérente.")
        if self.org_id != proof["author_org_id"] and self.org_id not in proof["recipients"]:
            raise ProblemError("NOT_FOUND")
        if self.chain.status(self.org_id) != "active":
            raise ProblemError("ORG_NOT_ACTIVE")
        if detail and proof["status"] != "active":
            raise ProblemError("PACKAGE_UNAVAILABLE", "Publication retirée : justification non transmise.")
        return proof

    def _records(self, pub, version):
        result = self.chain.assessments(pub, version)
        if (not isinstance(result, dict) or result.get("publication_id") != pub or result.get("version") != version
                or not isinstance(result.get("assessments"), list) or len(result["assessments"]) > 33):
            raise ProblemError("CHAIN_UNREACHABLE", "Évaluations du registre incohérentes.")
        seen, records = set(), []
        for row in result["assessments"]:
            if (schemas.errors("assessment.schema.json", row) or row["publication_id"] != pub or row["version"] != version
                    or row["assessor_org_id"] in seen):
                raise ProblemError("CHAIN_UNREACHABLE", "Évaluations du registre incohérentes.")
            seen.add(row["assessor_org_id"])
            records.append(row)
        return records

    def listing(self, pub, version):
        pub, number = self.reference(pub, version)
        proof = self._proof(pub, number)
        items = []
        for row in self._records(pub, number):
            name = None
            try:
                entry = self.directory.entry(row["assessor_org_id"])
                if isinstance(entry, dict) and entry.get("org_id") == row["assessor_org_id"]:
                    candidate = entry.get("display_name")
                    if isinstance(candidate, str): name = candidate[:80]
            except (DirectoryUnavailable, RecipientRejected):
                pass  # Attribution remains the immutable registry org_id, never an invented name.
            eligible = proof["status"] == "active" and self.org_id in (row["assessor_org_id"], proof["author_org_id"])
            items.append(dict(assessment=row, display_name=name, justification_access="eligible" if eligible else "restricted"))
        # Recheck access if it changed while names/registry records were being read.
        current = self._proof(pub, number)
        for item in items:
            eligible = current["status"] == "active" and self.org_id in (item["assessment"]["assessor_org_id"], current["author_org_id"])
            item["justification_access"] = "eligible" if eligible else "restricted"
        return dict(publication_id=pub, version=number, source="registry", items=items)

    def _target(self, pub, version, assessor):
        if not isinstance(assessor, str) or not packets.BYTES32.fullmatch(assessor):
            raise ProblemError("VALIDATION_FAILED", "Organisation évaluatrice invalide.")
        proof = self._proof(pub, version, detail=True)
        if self.org_id not in (assessor, proof["author_org_id"]):
            raise ProblemError("NOT_FOUND")  # US-044 policy: assessor and original producer only
        record = next((row for row in self._records(pub, version) if row["assessor_org_id"] == assessor), None)
        if record is None:
            raise ProblemError("NOT_FOUND")
        return proof, record

    @staticmethod
    def _check_response(status):
        if status in (403, 404): raise ProblemError("NOT_FOUND")
        if status == 410: raise ProblemError("PACKAGE_UNAVAILABLE")
        if status != 200: raise ProblemError("PRODUCER_UNAVAILABLE", "Service de justification indisponible.")

    def open(self, pub, version, assessor):
        pub, number = self.reference(pub, version)
        proof, record = self._target(pub, number, assessor)
        try:
            if assessor == self.org_id:
                blob = self.own.package(pub, str(number), self.org_id).blob
                entry = self.own.envelope(pub, str(number), self.org_id)
            else:
                try:
                    identity = self.directory.entry(assessor)
                except RecipientRejected:
                    raise ProblemError("NOT_FOUND") from None
                except DirectoryUnavailable:
                    raise ProblemError("CHAIN_UNREACHABLE", "Annuaire indisponible : aucun détail affiché.") from None
                if (not isinstance(identity, dict) or identity.get("org_id") != assessor or identity.get("status") != "active"
                        or not isinstance(identity.get("exchange_endpoint"), str)):
                    raise ProblemError("PRODUCER_UNAVAILABLE", "Point d'échange vérifié indisponible.")
                endpoint = identity["exchange_endpoint"]
                base = assessments.EXCHANGE.format(publication_id=pub, version=number)
                status, blob, _ = self.client.get(endpoint, assessor, base + "/package", MAX_JUSTIFICATION_PACKET)
                self._check_response(status)
                # The registry hash is checked before any envelope fetch or decryption.
                if not hmac.compare_digest(packets.fingerprint(blob), record["justification_sha256"]):
                    raise ProblemError("CONFLICT", "Empreinte de justification différente du registre.")
                status, raw, _ = self.client.get(endpoint, assessor, base + "/key-envelope", MAX_ENVELOPE_BYTES)
                self._check_response(status)
                entry = json.loads(raw)
            if len(blob) > MAX_JUSTIFICATION_PACKET:
                raise ProblemError("CONFLICT", "Justification protégée trop volumineuse.")
            envelope = envelopes.Envelope.from_manifest_entry(entry, publication_id=pub, version=number)
            key = self.keyring().unwrap(envelope)
            clear = packets.open_packet(blob, key, packets.PacketContext(pub, number, assessor),
                expected_sha256=record["justification_sha256"], profile=assessments.PROFILE)
            if (clear["content"]["author_org_id"] != proof["author_org_id"]
                    or any(clear["content"][name] != record[name] for name in ("verdict", "confidence"))):
                raise ProblemError("CONFLICT", "Le contexte de justification ne correspond pas à l'avis.")
        except packets.PacketError as error:
            raise ProblemError("CONFLICT", "Justification non vérifiable : aucun contenu affiché.") from None
        except Rejected as error:
            raise ProblemError("CONFLICT", "Réponse de justification invalide : aucun contenu affiché.") from None
        except (ValueError, OSError, TypeError):
            raise ProblemError("CONFLICT", "Justification illisible : aucun contenu affiché.") from None
        current_proof, current = self._target(pub, number, assessor)
        if (current != record or any(current_proof[name] != proof[name] for name in ("author_org_id", "ciphertext_hash"))):
            raise ProblemError("CONFLICT", "Le registre a changé pendant la vérification.")
        return dict(assessment=record, justification=clear["content"]["justification"],
                    integrity=dict(expected_sha256=record["justification_sha256"], computed_sha256=packets.fingerprint(blob), match=True))
