"""Transport-independent directory policy, with no production admission fallback."""
from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
import re

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from ztc_auth import ProblemError, ServiceTokenAuthenticator
from ctishare_crypto import verify_request

from .domain import ADDRESS, KID, ORG, public_rsa, timestamp


@dataclass(frozen=True)
class AdmittedGatewayKey:
    key: object

    def get(self):
        return self.key


class DirectoryService:
    def __init__(self, settings, store, admissions, registry, clock):
        self.settings, self.store, self.admissions, self.registry, self.clock = settings, store, admissions, registry, clock
        directory = settings.contracts
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in (directory / "v1/schemas").glob("*.json")]
        schema = json.loads((directory / "public-key-directory/directory.schema.json").read_text(encoding="utf-8"))
        resources = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in docs + [schema])
        self.validator = Draft202012Validator({"$ref": schema["$id"] + "#/$defs/declaration"},
                                             registry=resources, format_checker=FormatChecker())

    def approved(self, org_id):
        try:
            record = self.admissions.resolve(org_id)
            if record is not None and (record.org_id != org_id or not ADDRESS.fullmatch(record.publisher_account)
                                       or int(record.publisher_account[2:], 16) == 0):
                raise ValueError()
            return record
        except ProblemError:
            raise
        except Exception:
            raise ProblemError("INTERNAL", "Approved admission source unavailable.") from None

    def active(self, approved):
        try:
            registered = self.registry.resolve(approved.org_id)
        except ProblemError:
            raise
        except Exception:
            raise ProblemError("CHAIN_UNREACHABLE") from None
        if registered is None or not registered.active:
            raise ProblemError("ORG_NOT_ACTIVE")
        if registered.publisher_account.lower() != approved.publisher_account.lower():
            raise ProblemError("ACCESS_DENIED", "Admission account does not match the registry.")

    def authenticate(self, method, target, headers, body):
        org = headers.get("cti-share-org", "")
        kid = headers.get("cti-share-kid", "")
        nonce = headers.get("cti-share-nonce", "")
        signature = headers.get("cti-share-signature", "")
        content_hash = headers.get("cti-share-content-sha256", "")
        if (not ORG.fullmatch(org) or not KID.fullmatch(kid)
                or not re.fullmatch(r"[A-Za-z0-9_-]{22}", nonce)
                or not re.fullmatch(r"[A-Za-z0-9_-]{86}", signature)
                or not re.fullmatch(r"[0-9a-f]{64}", content_hash)):
            raise ProblemError("UNAUTHENTICATED")
        try:
            decoded = base64.urlsafe_b64decode(nonce + "==")
            if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != nonce:
                raise ValueError()
            decoded_signature = base64.urlsafe_b64decode(signature + "==")
            if base64.urlsafe_b64encode(decoded_signature).decode().rstrip("=") != signature:
                raise ValueError()
            date = timestamp(headers.get("cti-share-date", ""))
        except (ValueError, TypeError):
            raise ProblemError("UNAUTHENTICATED") from None
        now = self.clock()
        if abs((now - date).total_seconds()) > 120:
            raise ProblemError("CLOCK_SKEW")
        if not hmac.compare_digest(hashlib.sha256(body).hexdigest(), content_hash):
            raise ProblemError("SIGNATURE_INVALID")
        approved = self.approved(org)
        if approved is None:
            raise ProblemError("SIGNATURE_INVALID")
        key = next((k.key for k in approved.signing_keys if k.kid == kid and k.not_before <= now
                    and (k.revoked_at is None or k.revoked_at > now)), None)
        if key is None:
            raise ProblemError("SIGNATURE_INVALID")
        try:
            verify_request(key, signature, chain_id=self.settings.chain_id, org_id=org, kid=kid,
                recipient_org_id=self.settings.coordinator_org_id, method=method, target=target,
                body=body, date=headers["cti-share-date"], nonce=nonce)
        except Exception:
            raise ProblemError("SIGNATURE_INVALID") from None
        self.store.reserve_nonce(org, nonce, now.timestamp())
        self.active(approved)
        return approved

    def declare(self, approved, org_id, target, headers, body):
        if approved.org_id != org_id:
            raise ProblemError("ACCESS_DENIED")
        try:
            auth = ServiceTokenAuthenticator(AdmittedGatewayKey(approved.gateway_key), service="admin",
                                            org_slug=approved.org_slug, org_id=approved.org_id)
            principal = auth(headers, {})
        except ProblemError:
            raise
        except Exception:
            raise ProblemError("UNAUTHENTICATED") from None
        if principal.role != "org_admin":
            raise ProblemError("ROLE_FORBIDDEN")
        try:
            def unique_pairs(pairs):
                result = {}
                for k, v in pairs:
                    if k in result:
                        raise ValueError()
                    result[k] = v
                return result
            data = json.loads(body, object_pairs_hook=unique_pairs)
            self.validator.validate(data)
            if data["operation_id"] != headers.get("idempotency-key"):
                raise ValueError()
        except Exception:
            raise ProblemError("VALIDATION_FAILED", "Invalid key declaration.") from None

        def build_entry():
            pem, fingerprint = public_rsa(data["public_key_pem"])
            if fingerprint != data["fingerprint_sha256"] or (data.get('previous_kid') is None and fingerprint != public_rsa(approved.candidate_pem)[1]):
                raise ProblemError("VALIDATION_FAILED", "Public key does not match the approved declaration.")
            return dict(org_id=org_id, publisher_account=approved.publisher_account.lower(), kid=data["kid"],
                alg="RSA-OAEP-256", modulus_bits=3072, public_key_pem=pem, fingerprint_sha256=fingerprint,
                not_before=self.clock().replace(microsecond=0).isoformat().replace("+00:00", "Z"))

        entry, replay = self.store.declare(approved.org_id, target, data["operation_id"],
                                          hashlib.sha256(body).hexdigest(), build_entry, data.get('previous_kid'))
        # Even idempotent responses must remain bound to the currently verified account.
        if entry["publisher_account"].lower() != approved.publisher_account.lower():
            raise ProblemError("ACCESS_DENIED")
        return entry, replay

    def entry(self, caller, org_id, profile=None):
        """Entrée d'annuaire (getDirectoryEntry, US-021) : construite uniquement à partir d'une admission
        approuvée, d'une organisation active on-chain avec le même compte, et de la clé déclarée."""
        target = caller if caller.org_id == org_id else self.approved(org_id)
        if target is None:
            raise ProblemError("NOT_FOUND")
        self.active(target)
        key = self.store.current(org_id)
        if key is None:
            raise ProblemError("NOT_FOUND")
        if key["publisher_account"].lower() != target.publisher_account.lower():
            raise ProblemError("ACCESS_DENIED")
        known = (profile(org_id) if profile else None) or {}
        raw = lambda k: base64.urlsafe_b64encode(k.public_bytes_raw()).decode().rstrip("=")
        stamp = lambda d: d.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        entry = {
            "org_id": org_id,
            "display_name": known.get("display_name") or target.org_slug,
            "status": "active",
            "publisher_account": target.publisher_account.lower(),
            "encryption_keys": [{k: key[k] for k in ("kid", "alg", "modulus_bits", "public_key_pem",
                                                     "fingerprint_sha256", "not_before")}],
            "request_signing_keys": [dict({"kid": k.kid, "alg": "Ed25519", "public_key": raw(k.key),
                                           "not_before": stamp(k.not_before)},
                                          **({"revoked_at": stamp(k.revoked_at)} if k.revoked_at else {}))
                                     for k in target.signing_keys],
            "created_at": key["not_before"], "updated_at": key["not_before"],
        }
        if known.get("exchange_endpoint"):
            entry["exchange_endpoint"] = known["exchange_endpoint"]
        return entry

    # Une entrée écartée de la liste ne révèle rien : organisation suspendue, plus admise ou compte divergent.
    SKIPPED = frozenset({"NOT_FOUND", "ORG_NOT_ACTIVE", "ACCESS_DENIED"})

    def listing(self, caller, profile=None):
        """listDirectory (US-020) : mêmes contrôles que getDirectoryEntry, appliqués à chaque organisation.
        Une panne de registre ou d'admission fait échouer toute la liste (échec fermé, jamais de liste partielle
        présentée comme complète)."""
        items = []
        for org_id in self.store.org_ids():
            try:
                items.append(self.entry(caller, org_id, profile))
            except ProblemError as exc:
                if exc.code not in self.SKIPPED:
                    raise
        stamp = self.clock().replace(microsecond=0).isoformat().replace("+00:00", "Z")
        return {"items": items, "signed_at": stamp}

    def read(self, caller, org_id, kid):
        target = caller if caller.org_id == org_id else self.approved(org_id)
        if target is None:
            raise ProblemError("NOT_FOUND")
        self.active(target)
        entry = self.store.read(org_id, kid)
        if entry is None:
            raise ProblemError("NOT_FOUND")
        if entry["publisher_account"].lower() != target.publisher_account.lower():
            raise ProblemError("ACCESS_DENIED")
        return entry
