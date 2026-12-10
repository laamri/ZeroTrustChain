"""Production adapters: authenticated admission HTTP reads and verified Besu reads."""
import base64
import json
import re
import ssl

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from web3 import Web3
from web3.exceptions import ContractLogicError
from ztc_auth import ProblemError
from ztc_chain import compat
from ztc_chain import manifest as mf

from .domain import ApprovedOrganization, RegistryOrganization, SigningKey, ADDRESS, KID, ORG, public_rsa, timestamp


class HttpAdmissionSource:
    def __init__(self, settings):
        self.settings = settings

    def resolve(self, org_id):
        s = self.settings
        if not s.admission_url:
            raise ProblemError("INTERNAL", "Approved admission source unavailable.")
        try:
            context = ssl.create_default_context(cafile=str(s.admission_ca))
            context.load_cert_chain(str(s.admission_cert), str(s.admission_key))
            with httpx.Client(verify=context, timeout=httpx.Timeout(5, connect=2),
                              follow_redirects=False, trust_env=False) as client:
                with client.stream("GET", s.admission_url.rstrip("/") +
                                   f"/internal/admin/admissions/{org_id}/approved-key") as response:
                    if response.status_code == 404:
                        return None
                    if response.status_code != 200:
                        raise ValueError()
                    chunks, total = [], 0
                    for chunk in response.iter_bytes():
                        total += len(chunk)
                        if total > 65536:
                            raise ValueError()
                        chunks.append(chunk)
                    return self.parse(json.loads(b"".join(chunks)), org_id)
        except Exception:
            # Never return a previously cached approval or expose a remote payload/error.
            raise ProblemError("INTERNAL", "Approved admission source unavailable.") from None

    parse = staticmethod(lambda data, org_id: parse_approved_admission(data, org_id))


def parse_approved_admission(data, org_id):
    allowed = {"schema_version", "decision", "org_id", "publisher_account", "org_slug",
               "approved_encryption_public_key_pem", "request_signing_keys", "gateway_service_token_public_key"}
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data.get("schema_version") != 1 or data.get("decision") != "approved"):
        raise ValueError()
    if set(data) != allowed:
        raise ValueError()
    if data.get("org_id") != org_id or not ORG.fullmatch(org_id):
        raise ValueError()
    account = data["publisher_account"]
    if not isinstance(account, str) or not ADDRESS.fullmatch(account) or int(account[2:], 16) == 0:
        raise ValueError()
    if not re.fullmatch(r"org-[a-z0-9]+(?:-[a-z0-9]+)*", data["org_slug"]):
        raise ValueError()
    pem, _ = public_rsa(data["approved_encryption_public_key_pem"])

    def key(raw):
        if not isinstance(raw, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", raw):
            raise ValueError()
        decoded = base64.urlsafe_b64decode(raw + "=")
        if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != raw:
            raise ValueError()
        return Ed25519PublicKey.from_public_bytes(decoded)

    keys = data["request_signing_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8:
        raise ValueError()
    parsed = []
    for item in keys:
        if not isinstance(item, dict) or not {"kid", "alg", "public_key", "not_before"} <= item.keys() or \
                item.keys() - {"kid", "alg", "public_key", "not_before", "revoked_at"}:
            raise ValueError()
        if item.get("alg") != "Ed25519" or not KID.fullmatch(item["kid"]):
            raise ValueError()
        parsed.append(SigningKey(item["kid"], key(item["public_key"]), timestamp(item["not_before"]),
                                 timestamp(item["revoked_at"]) if "revoked_at" in item else None))
    if len({k.kid for k in parsed}) != len(parsed):
        raise ValueError()
    gateway_key = key(data["gateway_service_token_public_key"])
    public_bytes = lambda k: k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if any(public_bytes(k.key) == public_bytes(gateway_key) for k in parsed):
        raise ValueError()
    return ApprovedOrganization(org_id, account.lower(), data["org_slug"], pem, tuple(parsed), gateway_key)

class LocalAdmissionSource:
    """Compose two verified public sources within admin; never trust declaration fields."""
    def __init__(self, membership, store):
        self.membership, self.store = membership, store

    def resolve(self, org_id):
        admission = self.membership.approved_admission(org_id)
        if admission is None:
            return None
        enrollment = self.store.gateway_enrollment(org_id)
        if enrollment is None:
            raise ProblemError("INTERNAL", "Gateway enrollment required.")
        if any(admission[name].lower() != enrollment[name].lower()
               for name in ("org_id", "org_slug", "publisher_account")):
            raise ProblemError("ACCESS_DENIED", "Gateway enrollment does not match admission.")
        return parse_approved_admission({**admission,
            "gateway_service_token_public_key": enrollment["public_key"]}, org_id)


class BesuOrganizationRegistry:
    def __init__(self, settings):
        self.settings = settings

    def resolve(self, org_id):
        s = self.settings
        if not s.rpc_url or not s.manifest_file:
            raise ProblemError("CHAIN_UNREACHABLE", "Organization registry unavailable.")
        try:
            manifest = mf.load(s.manifest_file)
            entry = manifest["contracts"]["OrganizationRegistry"]
            if entry["mock"]:
                raise ValueError()
            w3 = compat.connect(s.rpc_url, timeout=5)
            identity = compat.chain_identity(w3)
            if identity.chain_id != s.chain_id or compat.check_chain(manifest, identity):
                raise ValueError()
            # Validate only OrganizationRegistry: PublicationRegistry is not a dependency.
            if compat.check_deployed_code({"contracts": {"OrganizationRegistry": entry}}, w3):
                raise ValueError()
            contract = w3.eth.contract(address=Web3.to_checksum_address(entry["address"]), abi=entry["abi"])
            try:
                account, status = contract.functions.getOrganization(bytes.fromhex(org_id[2:])).call()
            except ContractLogicError as error:
                from eth_utils import keccak
                selector = "0x" + keccak(text="OrganizationNotFound(bytes32)")[:4].hex()
                data = getattr(error, "data", None)
                if (isinstance(data, str) and len(data) == 74 and data.lower().startswith(selector)
                        and data[10:].lower() == org_id[2:]):
                    return None
                raise
            if not ADDRESS.fullmatch(account) or int(account[2:], 16) == 0 or status not in (1, 2):
                raise ValueError()
            return RegistryOrganization(account.lower(), status == 1)
        except Exception:
            raise ProblemError("CHAIN_UNREACHABLE", "Organization registry unavailable.") from None
