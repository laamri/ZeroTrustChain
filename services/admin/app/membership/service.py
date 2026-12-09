"""Règles des demandes d'adhésion (US-014), indépendantes du transport HTTP.

- Dépôt anonyme : champs validés contre le contrat v1, clés publiques vérifiées, doublon actif refusé.
  Aucun droit n'est créé : ni registre, ni annuaire, ni compte. La demande reste `pending`.
- Suivi : jeton opaque de 256 bits, remis une fois ; seule son empreinte SHA-256 est conservée.
  Jeton absent, invalide, expiré, révoqué ou d'une autre demande : même refus 401.
- Coordinateur : jeton de service de sa passerelle (aud ztc:admin) et rôle lu dans la matrice v1.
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
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from ztc_auth import ProblemError, PublicKeyFile, RoleMatrix, ServiceTokenAuthenticator

from ..directory.domain import public_rsa
from .store import MembershipStore

V1 = "https://contracts.zerotrustchain.local/v1/schemas/"
LOCAL_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
STATUSES = ("pending", "approved", "rejected")
TRACKING_REFUSED = "Jeton de suivi absent, invalide ou expiré."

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


def _iso(moment):
    if moment.tzinfo is None or moment.utcoffset().total_seconds() != 0:
        raise ValueError("UTC datetime required")
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _key(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class MembershipService:
    def __init__(self, settings, coordinator_org_id, contracts_dir, clock, *, matrix=None):
        self.settings, self.clock = settings, clock
        self.store = MembershipStore(settings.database)
        schemas = [json.loads(p.read_text(encoding="utf-8")) for p in (contracts_dir / "v1/schemas").glob("*.json")]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
        # Les $ref relatives du contrat (../schemas/x.json) sont résolues depuis un document fictif de v1/openapi/.
        document = {"$id": V1.replace("/schemas/", "/openapi/") + "membership-request.json", **REQUEST_SCHEMA}
        self.validator = Draft202012Validator(document, registry=registry, format_checker=FormatChecker())
        self.matrix = matrix or RoleMatrix.load()
        self.coordinator = ServiceTokenAuthenticator(PublicKeyFile(settings.gateway_public_key_file),
                                                     service="admin", org_slug=settings.coordinator_org_slug,
                                                     org_id=coordinator_org_id)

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

    # ------------------------------------------------------------------ suivi par le demandeur
    def status(self, client, request_id, authorization):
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
        return {k: row[k] for k in ("request_id", "status", "submitted_at", "updated_at")}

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
                               errors=[{"pointer": "/status", "message": "pending, approved ou rejected."}])
        return {"items": self.store.list(status, self.settings.list_limit)}

    def get(self, headers, request_id):
        self.authorize("getMembershipRequest", headers)
        record = self.store.get(request_id) if LOCAL_ID.fullmatch(request_id) else None
        if record is None:
            raise ProblemError("NOT_FOUND")
        return record
