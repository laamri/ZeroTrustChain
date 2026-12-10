"""Règles des demandes d'adhésion (US-014) et de leur admission (US-015), indépendantes du transport HTTP.

- Dépôt anonyme : champs validés contre le contrat v1, clés publiques vérifiées, doublon actif refusé.
  Aucun droit n'est créé : ni registre, ni annuaire, ni compte. La demande reste `pending`.
- Suivi : jeton opaque de 256 bits, remis une fois ; seule son empreinte SHA-256 est conservée.
  Jeton absent, invalide, expiré, révoqué ou d'une autre demande : même refus 401.
- Preuve de contrôle du compte (ADR-001 D13) : défi EIP-191 lié à la chaîne, au registre, à la demande,
  au dossier, à un nonce à usage unique et à une expiration ; signé localement par l'entreprise.
- Coordinateur : jeton de service de sa passerelle (aud ztc:admin) et rôle lu dans la matrice v1.
- Admission : org_id aléatoire enregistré avant la soumission de register_org au service blockchain de D ;
  approved seulement après confirmation et vérification du compte dans OrganizationRegistry ; résultat
  inconnu → approving conservé et réconcilié ; échec définitif vérifié → pending, org_id conservé.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import unicodedata
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from eth_account import Account
from eth_account.messages import encode_defunct
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from ztc_auth import ProblemError, PublicKeyFile, RoleMatrix, ServiceTokenAuthenticator

from ..directory.domain import public_rsa
from .ledger import LedgerRejected, LedgerUnavailable
from .store import MembershipStore

V1 = "https://contracts.zerotrustchain.local/v1/schemas/"
LOCAL_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
SIGNATURE = re.compile(r"0x[0-9a-fA-F]{130}")
STATUSES = ("pending", "approving", "approved", "rejected")
TRACKING_REFUSED = "Jeton de suivi absent, invalide ou expiré."
PROOF_REFUSED = "Preuve refusée : défi inconnu, expiré ou déjà utilisé, ou signature d'un autre compte."
DETAIL_FIELDS = ("request_id", "status", "submitted_at", "updated_at", "legal_name", "contact_email", "display_name",
                 "exchange_endpoint", "encryption_key", "request_signing_key", "publisher_account")
DOSSIER_FIELDS = ("legal_name", "contact_email", "display_name", "exchange_endpoint", "encryption_key",
                  "request_signing_key", "publisher_account")

# Corps du dépôt : copie exacte du requestBody de requestMembership (admin.openapi.yaml).
# Un test compare les deux pour empêcher toute divergence.
REQUEST_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["legal_name", "contact_email", "display_name", "exchange_endpoint", "encryption_key",
                 "request_signing_key", "publisher_account"],
    "properties": {
        "legal_name": {"type": "string", "maxLength": 200},
        "contact_email": {"type": "string", "format": "email"},
        "display_name": {"$ref": "../schemas/organization.schema.json#/properties/display_name"},
        "exchange_endpoint": {"$ref": "../schemas/organization.schema.json#/properties/exchange_endpoint"},
        "encryption_key": {"$ref": "../schemas/organization.schema.json#/properties/encryption_keys/items"},
        "request_signing_key": {"$ref": "../schemas/organization.schema.json#/properties/request_signing_keys/items"},
        "publisher_account": {"$ref": "../schemas/common.schema.json#/$defs/Address"},
    },
}

# Corps de la décision : copie exacte du requestBody de decideMembership (comparée par un test).
DECISION_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["decision", "reason"],
    "properties": {
        "decision": {"enum": ["approve", "reject"]},
        "reason": {"type": "string", "minLength": 1, "maxLength": 500},
        "org_slug": {
            "description": "Obligatoire pour approve. Unique parmi les admissions, différent du coordinateur.",
            "type": "string", "pattern": "^org-[a-z0-9]+(-[a-z0-9]+)*$", "maxLength": 40},
        "documents_verified": {
            "description": "Obligatoire et vrai pour approve : justificatifs contrôlés hors chaîne par le coordinateur.",
            "type": "boolean"},
    },
    "if": {"properties": {"decision": {"const": "approve"}}},
    "then": {"required": ["org_slug", "documents_verified"], "properties": {"documents_verified": {"const": True}}},
    "else": {"not": {"anyOf": [{"required": ["org_slug"]}, {"required": ["documents_verified"]}]}},
}

# Corps de la preuve : copie exacte du requestBody de submitAccountProof (comparée par un test).
PROOF_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["nonce", "signature"],
    "properties": {
        "nonce": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
        "signature": {"type": "string", "pattern": "^0x[0-9a-fA-F]{130}$"},
    },
}


def _iso(moment):
    if moment.tzinfo is None or moment.utcoffset().total_seconds() != 0:
        raise ValueError("UTC datetime required")
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _key(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def enrollment_digest(record):
    dossier = {name: record[name] for name in DOSSIER_FIELDS}
    dossier["publisher_account"] = dossier["publisher_account"].lower()
    return "0x" + _sha256(canonical(dossier))


def proof_message(chain_id, registry, request_id, account, digest, nonce, expires_at):
    return "|".join(("CTI-SHARE/v1", "account-proof", str(chain_id), registry.lower(), request_id, account.lower(),
                     digest, nonce, expires_at))


def _parse(raw_body, validator):
    try:
        body = json.loads(raw_body)
    except (ValueError, UnicodeDecodeError):
        raise ProblemError("VALIDATION_FAILED", "Corps JSON invalide.") from None
    pointers = sorted({"".join("/" + str(p) for p in e.absolute_path) for e in validator.iter_errors(body)})
    if pointers:
        raise ProblemError("VALIDATION_FAILED", "Requête invalide.", errors=[
            {"pointer": p, "message": "Valeur absente ou refusée par le contrat."} for p in pointers[:50]])
    return body


class MembershipService:
    def __init__(self, settings, coordinator_org_id, contracts_dir, clock, *, matrix=None, registry=None,
                 chain=None, ledger=None):
        self.settings, self.clock = settings, clock
        self.coordinator_org_id = coordinator_org_id
        self.registry, self.chain, self.ledger = registry, chain, ledger
        self.store = MembershipStore(settings.database)
        schemas = [json.loads(p.read_text(encoding="utf-8")) for p in (contracts_dir / "v1/schemas").glob("*.json")]
        registry_docs = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
        # Les $ref relatives du contrat (../schemas/x.json) sont résolues depuis un document fictif de v1/openapi/.
        document = {"$id": V1.replace("/schemas/", "/openapi/") + "membership-request.json", **REQUEST_SCHEMA}
        self.validator = Draft202012Validator(document, registry=registry_docs, format_checker=FormatChecker())
        self.decision_validator = Draft202012Validator(DECISION_SCHEMA)
        self.proof_validator = Draft202012Validator(PROOF_SCHEMA)
        self.matrix = matrix or RoleMatrix.load()
        self.coordinator = ServiceTokenAuthenticator(PublicKeyFile(settings.gateway_public_key_file),
                                                     service="admin", org_slug=settings.coordinator_org_slug,
                                                     org_id=coordinator_org_id)


    def profile(self, org_id):
        try:
            return self.store.profile(org_id)
        except Exception:
            return None
    def now(self):
        return _iso(self.clock())

    # ------------------------------------------------------------------ dépôt
    def validate(self, body):
        pointers = []
        for error in self.validator.iter_errors(body):
            base = "".join("/" + str(p) for p in error.absolute_path)
            if error.validator == "required" and isinstance(error.instance, dict):
                # Un champ manquant est désigné par son propre pointeur, pas par celui de l'objet parent.
                candidates = [f"{base}/{name}" for name in error.validator_value if name not in error.instance]
            else:
                candidates = [base]
            pointers += [p for p in candidates if p not in pointers]
        if pointers:
            raise ProblemError("VALIDATION_FAILED", "Demande invalide.", errors=[
                {"pointer": p, "message": "Valeur absente ou refusée par le contrat."} for p in sorted(pointers)[:50]])
        problems = []
        if not body["legal_name"].strip():
            problems.append("/legal_name")
        try:
            _, fingerprint = public_rsa(body["encryption_key"]["public_key_pem"])
            if fingerprint != body["encryption_key"]["fingerprint_sha256"].lower():
                problems.append("/encryption_key/fingerprint_sha256")
        except ProblemError:
            problems.append("/encryption_key/public_key_pem")
        try:
            raw = body["request_signing_key"]["public_key"]
            decoded = base64.urlsafe_b64decode(raw + "=")
            if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != raw or decoded == bytes(32):
                raise ValueError()
            Ed25519PublicKey.from_public_bytes(decoded)
        except ValueError:
            problems.append("/request_signing_key/public_key")
        if int(body["publisher_account"][2:], 16) == 0:
            problems.append("/publisher_account")
        if problems:
            raise ProblemError("VALIDATION_FAILED", "Demande invalide.",
                               errors=[{"pointer": p, "message": "Valeur refusée."} for p in problems])

    def submit(self, client, raw_body):
        now = self.clock()
        window = self.settings.submission_window.total_seconds()
        self.store.hit("submit", client, limit=self.settings.submissions_per_window, window_seconds=window,
                       now=now.timestamp())
        try:
            body = json.loads(raw_body)
        except (ValueError, UnicodeDecodeError):
            raise ProblemError("VALIDATION_FAILED", "Corps JSON invalide.") from None
        self.validate(body)
        request_id = str(uuid.uuid4())
        token = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        submitted, expires = _iso(now), _iso(now + self.settings.tracking_ttl)
        self.store.create({
            "request_id": request_id, "status": "pending",
            "legal_name": body["legal_name"].strip(), "legal_name_key": _key(body["legal_name"]),
            "contact_email": body["contact_email"], "contact_email_key": body["contact_email"].strip().lower(),
            "display_name": body["display_name"], "exchange_endpoint": body["exchange_endpoint"],
            "encryption_key": body["encryption_key"], "request_signing_key": body["request_signing_key"],
            "publisher_account": body["publisher_account"], "publisher_account_key": body["publisher_account"].lower(),
            "submitted_at": submitted, "updated_at": submitted,
            "tracking_token_sha256": token_digest(token), "tracking_expires_at": expires,
        })
        return {"request_id": request_id, "status": "pending", "tracking_token": token, "tracking_expires_at": expires}

    # ------------------------------------------------------------------ demandeur (jeton de suivi)
    def _tracked(self, client, request_id, authorization):
        now = self.clock()
        self.store.hit("status", client, limit=self.settings.status_reads_per_window,
                       window_seconds=self.settings.status_window.total_seconds(), now=now.timestamp())
        scheme, _, token = (authorization or "").partition(" ")
        token = token.strip()
        row = self.store.tracking(request_id) if LOCAL_ID.fullmatch(request_id) else None
        presented = token_digest(token) if scheme.lower() == "bearer" and TOKEN.fullmatch(token) else "0" * 64
        stored = row["tracking_token_sha256"] if row else "f" * 64
        # Comparaison à temps constant, effectuée même sans demande, pour ne rien révéler.
        valid = hmac.compare_digest(presented, stored)
        if (not row or not valid or row["tracking_revoked_at"] is not None
                or row["tracking_expires_at"] <= _iso(now)):
            raise ProblemError("UNAUTHENTICATED", TRACKING_REFUSED)
        return row

    def status(self, client, request_id, authorization):
        row = self._tracked(client, request_id, authorization)
        result = {k: row[k] for k in ("request_id", "status", "submitted_at", "updated_at")}
        result["account_proof_verified"] = row["account_proof_verified_at"] is not None
        return result

    def challenge(self, client, request_id, authorization):
        row = self._tracked(client, request_id, authorization)
        if row["status"] != "pending":
            raise ProblemError("CONFLICT", "La demande n'est plus en attente.")
        chain_id, registry = self.chain.context() if self.chain else (None, None)
        if chain_id is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Manifeste de la chaîne non configuré.")
        record = self.store.get(request_id)
        nonce = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        expires = _iso(self.clock() + self.settings.challenge_ttl)
        message = proof_message(chain_id, registry, request_id, record["publisher_account"],
                                enrollment_digest(record), nonce, expires)
        self.store.add_challenge(request_id, token_digest(nonce), message, expires)
        return {"message": message, "nonce": nonce, "expires_at": expires}

    def prove(self, client, request_id, authorization, raw_body):
        row = self._tracked(client, request_id, authorization)
        body = _parse(raw_body, self.proof_validator)
        message = self.store.consume_challenge(request_id, token_digest(body["nonce"]), self.now())
        if message is None or row["status"] != "pending":
            raise ProblemError("VALIDATION_FAILED", PROOF_REFUSED)
        record = self.store.get(request_id)
        chain_id, registry = self.chain.context()
        expected_prefix = proof_message(chain_id, registry, request_id, record["publisher_account"],
                                        enrollment_digest(record), body["nonce"], "")
        try:
            signer = Account.recover_message(encode_defunct(text=message), signature=body["signature"])
        except Exception:
            signer = None
        # Le message conservé doit encore correspondre au dossier, à la chaîne et au registre actuels.
        if (signer is None or signer.lower() != record["publisher_account"].lower()
                or not message.startswith(expected_prefix)):
            raise ProblemError("VALIDATION_FAILED", PROOF_REFUSED)
        verified_at = self.now()
        if not self.store.mark_proof_verified(request_id, verified_at):
            raise ProblemError("CONFLICT", "La demande n'est plus en attente.")
        return {"request_id": request_id, "account_proof_verified": True, "verified_at": verified_at}

    # ------------------------------------------------------------------ coordinateur
    def authorize(self, operation_id, headers):
        principal = self.coordinator(headers, {})
        if not self.matrix.is_known_role(principal.role) or not self.matrix.operation(operation_id).allows(principal.role):
            raise ProblemError("ROLE_FORBIDDEN", "Votre rôle ne permet pas cette action.")
        return principal

    def list(self, headers, status):
        self.authorize("listMembershipRequests", headers)
        if status not in STATUSES:
            raise ProblemError("VALIDATION_FAILED", "Statut inconnu.",
                               errors=[{"pointer": "/status", "message": "pending, approving, approved ou rejected."}])
        return {"items": self.store.list(status, self.settings.list_limit)}

    def get(self, headers, request_id):
        self.authorize("getMembershipRequest", headers)
        if not LOCAL_ID.fullmatch(request_id) or self.store.tracking(request_id) is None:
            raise ProblemError("NOT_FOUND")
        self.reconcile(request_id)
        return self.detail(request_id)

    def detail(self, request_id):
        record = self.store.get(request_id)
        result = {k: record[k] for k in DETAIL_FIELDS}
        result["account_proof"] = {"verified": record["account_proof_verified_at"] is not None}
        if record["account_proof_verified_at"]:
            result["account_proof"]["verified_at"] = record["account_proof_verified_at"]
        if record["decision"]:
            decision = {"decision": record["decision"], "reason": record["decision_reason"],
                        "decided_at": record["decided_at"]}
            if record["documents_verified"] is not None:
                decision["documents_verified"] = bool(record["documents_verified"])
            result["decision"] = decision
        admission = record["admission"]
        if admission:
            result["admission"] = {k: admission[k] for k in ("org_id", "org_slug", "operation_id", "tx_state",
                                                             "attempts")}
            for name in ("tx_hash", "block_number", "last_error", "approved_at"):
                if admission[name] is not None:
                    result["admission"][name] = admission[name]
        result["history"] = [{k: v for k, v in entry.items() if v is not None} for entry in record["history"]]
        return result

    def decide(self, headers, request_id, idempotency_key, raw_body):
        principal = self.authorize("decideMembership", headers)
        if not LOCAL_ID.fullmatch(request_id) or self.store.tracking(request_id) is None:
            raise ProblemError("NOT_FOUND")
        if not idempotency_key or not LOCAL_ID.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key absente ou invalide (UUID v4).",
                               errors=[{"pointer": "/headers/Idempotency-Key", "message": "UUID v4 attendu."}])
        body = _parse(raw_body, self.decision_validator)
        reason = body["reason"].strip()
        if not reason:
            raise ProblemError("VALIDATION_FAILED", "Motif obligatoire.",
                               errors=[{"pointer": "/reason", "message": "Motif vide."}])
        digest = _sha256(request_id + "\n" + canonical(body))
        if self._replayed(idempotency_key, request_id, digest):
            return self._resume(request_id)
        actor, now = principal.user_id, self.now()
        if body["decision"] == "reject":
            self._refuse_if_registered(request_id)
            try:
                self.store.reject(request_id, idempotency_key, digest, reason, actor, now)
            except ProblemError as error:
                if error.code in ("CONFLICT", "IDEMPOTENCY_CONFLICT") and self._replayed(idempotency_key, request_id,
                                                                                          digest):
                    return self.detail(request_id)
                raise
            return self.detail(request_id)
        if body["org_slug"] == self.settings.coordinator_org_slug:
            raise ProblemError("VALIDATION_FAILED", "Identifiant court réservé au coordinateur.",
                               errors=[{"pointer": "/org_slug", "message": "Réservé."}])
        if self.ledger is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Service blockchain du coordinateur non configuré.")
        try:
            self.store.start_approval(request_id, idempotency_key, digest, body["org_slug"], reason, actor, now,
                                      "0x" + secrets.token_hex(32), str(uuid.uuid4()))
        except ProblemError as error:
            if error.code in ("CONFLICT", "IDEMPOTENCY_CONFLICT") and self._replayed(idempotency_key, request_id,
                                                                                      digest):
                return self._resume(request_id)
            raise
        self._submit(request_id)
        return self.detail(request_id)

    def _replayed(self, key, request_id, digest):
        existing = self.store.idempotency(key)
        if existing is None:
            return False
        if existing["request_id"] != request_id or existing["body_sha256"] != digest:
            raise ProblemError("IDEMPOTENCY_CONFLICT", "Clé d'idempotence déjà utilisée avec un autre corps.")
        return True

    def _resume(self, request_id):
        self.reconcile(request_id)
        return self.detail(request_id)

    # ------------------------------------------------------------------ suivi de la transaction
    def _record_unknown(self, admission, error):
        self.store.record_task(admission["request_id"], admission["operation_id"], {"state": "unknown"}, self.now(),
                               error=error)

    def _submit(self, request_id):
        admission = self.store.admission(request_id)
        try:
            task = self.ledger.submit(admission["operation_id"], admission["org_id"], admission["publisher_account_key"])
        except LedgerUnavailable:
            self._record_unknown(admission, "Résultat inconnu : service blockchain injoignable. "
                                            "Nouvelle vérification à la prochaine consultation.")
            return
        except LedgerRejected as error:
            self.store.fail_approval(request_id, admission["operation_id"], {"state": "failed"},
                                     f"Refus du service blockchain avant envoi ({error.code}).", self.now())
            return
        self.store.record_task(request_id, admission["operation_id"], task, self.now(),
                               audit_action="transaction_submitted")
        self._settle(admission, task)

    def reconcile(self, request_id):
        """Relit l'opération courante d'une approbation en cours, ou d'une tentative échouée, sans la dupliquer."""
        admission = self.store.admission(request_id)
        if admission is None or admission["status"] in ("approved", "rejected"):
            return
        if admission["status"] == "pending":
            # Un envoi incertain déclaré en échec peut avoir abouti plus tard : le registre fait foi.
            self._adopt_if_registered(admission)
            return
        if self.ledger is None:
            self._record_unknown(admission, "Service blockchain du coordinateur non configuré.")
            return
        try:
            task = self.ledger.get(admission["operation_id"])
        except LedgerUnavailable:
            self._record_unknown(admission, "Résultat inconnu : service blockchain injoignable.")
            return
        except LedgerRejected as error:
            self._record_unknown(admission, f"Lecture de la transaction refusée ({error.code}).")
            return
        if task is None:
            # Jamais reçue : même operation_id, donc pas de doublon possible côté service blockchain.
            self._submit(request_id)
            return
        self.store.record_task(request_id, admission["operation_id"], task, self.now(),
                               audit_action="transaction_submitted")
        self._settle(admission, task)

    def _registered(self, admission):
        """True si OrganizationRegistry associe cet org_id à ce compte, actif ; None si le registre est illisible."""
        if self.registry is None:
            return None
        try:
            organization = self.registry.resolve(admission["org_id"])
        except ProblemError:
            return None
        return bool(organization and organization.active
                    and organization.publisher_account.lower() == admission["publisher_account_key"])

    def _settle(self, admission, task):
        state = task.get("state")
        if state not in ("confirmed", "reverted", "failed"):
            return
        registered = self._registered(admission)
        request_id, operation_id = admission["request_id"], admission["operation_id"]
        if registered:
            self.store.finish_approval(request_id, operation_id, task, self.projection(request_id), self.now())
        elif registered is None:
            self.store.record_task(request_id, operation_id, task, self.now(),
                                   error="Registre illisible : vérification à la prochaine consultation.")
        elif state == "confirmed":
            self.store.record_task(request_id, operation_id, task, self.now(),
                                   error="Transaction confirmée mais registre non concordant : approbation bloquée.")
        else:
            reason = (task.get("revert_reason") or "").strip()[:120]
            self.store.fail_approval(request_id, operation_id, task,
                                     f"Transaction {'revertée' if state == 'reverted' else 'échouée'}"
                                     + (f" : {reason}" if reason else "") + ".", self.now())

    def _adopt_if_registered(self, admission):
        if self._registered(admission):
            task = {"state": admission["tx_state"], "tx_hash": admission["tx_hash"],
                    "block_number": admission["block_number"]}
            self.store.finish_approval(admission["request_id"], admission["operation_id"], task,
                                       self.projection(admission["request_id"]), self.now())

    def _refuse_if_registered(self, request_id):
        admission = self.store.admission(request_id)
        if admission is None:
            return
        registered = self._registered(admission)
        if registered is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Registre illisible : refus impossible après une tentative "
                                                    "d'admission.")
        if registered:
            self._adopt_if_registered(admission)
            raise ProblemError("CONFLICT", "L'organisation est déjà inscrite au registre.")

    # ------------------------------------------------------------------ projection pour l'annuaire (US-020)
    def projection(self, request_id):
        record = self.store.get(request_id)
        admission = record["admission"]
        signing = record["request_signing_key"]
        return {
            "schema_version": 1, "decision": "approved", "org_id": admission["org_id"],
            "publisher_account": record["publisher_account"].lower(), "org_slug": admission["org_slug"],
            "approved_encryption_public_key_pem": record["encryption_key"]["public_key_pem"],
            "request_signing_keys": [{k: signing[k] for k in ("kid", "alg", "public_key", "not_before")}],
        }

    def approved_admission(self, org_id):
        """Admission approuvée au format de admission.schema.json, sans la clé de jetons de la passerelle
        (fournie par un canal administratif à définir avec le propriétaire de la passerelle)."""
        return self.store.approved_projection(org_id)
