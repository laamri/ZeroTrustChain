"""Accès à la chaîne pour l'admission (US-015), sans jamais détenir la clé de gouvernance.

- `ManifestChain` : chain_id et adresse d'OrganizationRegistry lus dans le manifeste de déploiement (US-012),
  pour lier la preuve de contrôle du compte à la bonne chaîne et au bon registre.
- `HttpLedger` : client du service blockchain de l'organisation D (US-013). Il soumet `register_org` et relit
  la tâche par son operation_id, avec un jeton d'appelant `service:admin` signé par la clé propre du service admin.
  La transaction est signée par le service blockchain avec le compte de gouvernance.
"""
import os
from pathlib import Path
import re
import secrets

import httpx
from ztc_auth import CallerTokenIssuer, ProblemError
from ztc_auth.service_tokens import load_or_create_signing_key, public_pem
from ztc_chain import manifest as mf

ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
TASK_STATES = ("pending", "submitted", "confirmed", "reverted", "failed")


class LedgerUnavailable(Exception):
    """Résultat inconnu (réseau, délai, réponse illisible) : rien ne peut être conclu."""


class LedgerRejected(Exception):
    """Refus explicite du service blockchain avant tout envoi (4xx) : échec définitif."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class ManifestChain:
    def __init__(self, chain_id, manifest_file):
        self.chain_id, self.manifest_file = chain_id, manifest_file

    def context(self):
        if not self.manifest_file:
            raise ProblemError("CHAIN_UNREACHABLE", "Manifeste de la chaîne non configuré.")
        try:
            manifest = mf.load(self.manifest_file)
            address = manifest["contracts"]["OrganizationRegistry"]["address"]
            if manifest["chain"]["chain_id"] != self.chain_id or not ADDRESS.fullmatch(address):
                raise ValueError()
        except Exception:
            raise ProblemError("CHAIN_UNREACHABLE", "Manifeste de la chaîne invalide.") from None
        return self.chain_id, address.lower()


def _task(data):
    if not isinstance(data, dict) or data.get("state") not in TASK_STATES:
        raise LedgerUnavailable("réponse illisible")
    return {k: data[k] for k in ("operation_id", "state", "tx_hash", "block_number", "confirmed_at", "revert_reason")
            if k in data}


class HttpLedger:
    def __init__(self, base_url, issuer, *, timeout=5.0, transport=None):
        self.base_url, self.issuer = base_url.rstrip("/"), issuer
        self.client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)

    @classmethod
    def from_settings(cls, settings):
        if not settings.ledger_url:
            return None
        key = load_or_create_signing_key(settings.caller_key_file)
        public_dir = settings.caller_public_dir
        public_dir.mkdir(parents=True, exist_ok=True)
        target, pem = public_dir / "admin.pub", public_pem(key)
        if not target.exists() or target.read_bytes() != pem:
            tmp = public_dir / f".admin.pub.{secrets.token_hex(4)}"
            tmp.write_bytes(pem)
            os.replace(tmp, target)
        return cls(settings.ledger_url, CallerTokenIssuer(key, org_slug=settings.coordinator_org_slug, caller="admin"))

    def _headers(self, **extra):
        return {"Authorization": f"Bearer {self.issuer.issue('blockchain')}", "Accept": "application/json", **extra}

    def submit(self, operation_id, org_id, account):
        return self.submit_action(operation_id, {"action": "register_org", "org_id": org_id, "account": account})

    def submit_action(self, operation_id, body):
        """Commande de gouvernance (register_org, suspend_org…) ; idempotente par operation_id."""
        try:
            response = self.client.post(f"{self.base_url}/internal/chain/transactions", json=body,
                                        headers=self._headers(**{"Idempotency-Key": operation_id}))
        except httpx.HTTPError:
            raise LedgerUnavailable("service blockchain injoignable") from None
        return self._parse(response)

    def get(self, operation_id):
        """Tâche existante, ou None si le service blockchain ne l'a jamais reçue."""
        try:
            response = self.client.get(f"{self.base_url}/internal/chain/transactions/{operation_id}",
                                       headers=self._headers())
        except httpx.HTTPError:
            raise LedgerUnavailable("service blockchain injoignable") from None
        if response.status_code == 404:
            return None
        return self._parse(response)

    @staticmethod
    def _parse(response):
        if response.status_code in (200, 202):
            try:
                return _task(response.json())
            except ValueError:
                raise LedgerUnavailable("réponse illisible") from None
        if 400 <= response.status_code < 500 and response.status_code not in (408, 429):
            try:
                code = response.json().get("code", "INTERNAL")
            except ValueError:
                code = "INTERNAL"
            raise LedgerRejected(str(code)[:40])
        raise LedgerUnavailable(f"HTTP {response.status_code}")
