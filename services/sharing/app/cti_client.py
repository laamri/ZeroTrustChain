"""Appel au service CTI de la même organisation (US-021) : seul CTI lit MISP (ADR-001 D12).

Le service sharing s'authentifie par un jeton d'appelant Ed25519 (US-013). Sa clé privée reste dans son
volume ; la clé publique est déposée dans le répertoire partagé lu par CTI (CALLER_PUBLIC_KEY_DIR).
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

import httpx
from ztc_auth import CallerTokenIssuer, ProblemError
from ztc_auth.service_tokens import load_or_create_signing_key, public_pem
from ztc_auth.observability import trace_headers

FILTERED_EVENTS = "/internal/cti/filtered-events"
MISP_IMPORTS = "/internal/cti/misp-imports"
FORWARDED_CODES = {"VALIDATION_FAILED", "DISTRIBUTION_VIOLATION", "NOT_FOUND", "MISP_UNREACHABLE",
                   "MISP_AUTHENTICATION_FAILED", "MISP_INVALID_RESPONSE"}


def sharing_caller_issuer(org_slug: str, data_dir: Path) -> CallerTokenIssuer:
    """Jeton d'appelant `service:sharing` (US-013), le même pour CTI et pour le service blockchain.

    La clé privée reste dans le volume du service ; la clé publique est déposée (remplacement atomique)
    dans le répertoire partagé lu par les services appelés (leur CALLER_PUBLIC_KEY_DIR).
    """
    key = load_or_create_signing_key(data_dir / "caller-sharing.key")
    public_dir = Path(os.environ.get("SHARING_CALLER_PUBLIC_DIR", "/run/ztc/sharing-caller-pub"))
    public_dir.mkdir(parents=True, exist_ok=True)
    target, pem = public_dir / "sharing.pub", public_pem(key)
    if not target.exists() or target.read_bytes() != pem:
        tmp = public_dir / f".sharing.pub.{secrets.token_hex(4)}"
        tmp.write_bytes(pem)
        os.replace(tmp, target)
    return CallerTokenIssuer(key, org_slug=org_slug, caller="sharing")


class CtiClient:
    def __init__(self, base_url: str, issuer: CallerTokenIssuer, *, timeout: float = 8.0, transport=None):
        self.base_url, self.issuer = base_url.rstrip("/"), issuer
        self.client = httpx.Client(timeout=httpx.Timeout(timeout, connect=2.0), transport=transport,
                                   follow_redirects=False, trust_env=False)

    @classmethod
    def from_env(cls, org_slug: str, data_dir: Path) -> "CtiClient | None":
        url = os.environ.get("CTI_URL", "").strip()
        if not url:
            return None
        return cls(url, sharing_caller_issuer(org_slug, data_dir))

    def filtered_event(self, request: dict) -> dict:
        return self._post(FILTERED_EVENTS, request, "Service CTI injoignable : aucun brouillon n'a été préparé.")

    def health(self) -> bool:
        try:
            response = self.client.get(self.base_url + "/internal/cti/health", headers=trace_headers())
            return response.status_code == 200 and response.json().get("status") == "ok"
        except (httpx.HTTPError, ValueError, AttributeError):
            return False

    def write_import(self, request: dict) -> dict:
        """US-032 : écriture MISP d'un clair vérifié ; idempotente côté CTI (UUID déterminé par la référence)."""
        body = self._post(MISP_IMPORTS, request, "Service CTI injoignable : rien n'a été importé.")
        if not isinstance(body.get("misp_event_uuid"), str) or not isinstance(body.get("already_imported"), bool):
            raise ProblemError("INTERNAL", "Réponse inattendue du service CTI.")
        return body

    def _post(self, path: str, request: dict, unreachable: str) -> dict:
        try:
            response = self.client.post(self.base_url + path, json=request, headers={
                "Authorization": f"Bearer {self.issuer.issue('cti')}", "Accept": "application/json", **trace_headers()})
        except httpx.HTTPError:
            raise ProblemError("MISP_UNREACHABLE", unreachable) from None
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code == 200 and isinstance(body, dict):
            return body
        if isinstance(body, dict) and body.get("code") in FORWARDED_CODES:
            errors = [e for e in body.get("errors") or [] if isinstance(e, dict)
                      and isinstance(e.get("pointer"), str) and isinstance(e.get("message"), str)][:50]
            raise ProblemError(body["code"], str(body.get("detail") or "")[:500] or None, errors=errors or None)
        raise ProblemError("INTERNAL", "Réponse inattendue du service CTI.")
