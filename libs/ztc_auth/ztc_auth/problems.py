"""Erreurs application/problem+json (RFC 9457) conformes à error.schema.json.

Partagé par la passerelle et les services. Le `detail` ne contient jamais de secret, de mot
de passe, de jeton ni de valeur saisie.
"""
from __future__ import annotations

import uuid
from typing import Any

from starlette.responses import JSONResponse

ERROR_BASE = "https://contracts.zerotrustchain.local/v1/errors/"

# Statut HTTP normatif de chaque code (Docs/contracts/v1/README.md, section Erreurs).
STATUS = {
    "VALIDATION_FAILED": 422,
    "UNAUTHENTICATED": 401,
    "ROLE_FORBIDDEN": 403,
    "ORG_NOT_ACTIVE": 403,
    "ACCESS_DENIED": 403,
    "NOT_FOUND": 404,
    "CONFLICT": 409,
    "IDEMPOTENCY_CONFLICT": 409,
    "RATE_LIMITED": 429,
    "TX_FAILED": 502,
    "CHAIN_UNREACHABLE": 503,
    "MISP_UNREACHABLE": 503,
    "MISP_AUTHENTICATION_FAILED": 502,
    "MISP_INVALID_RESPONSE": 502,
    "INTERNAL": 500,
    "SIGNATURE_INVALID": 401,
    "CLOCK_SKEW": 401,
    "REPLAY_DETECTED": 401,
    "PAYLOAD_TOO_LARGE": 413,
    "STORAGE_QUOTA_EXCEEDED": 507,
    "DISTRIBUTION_VIOLATION": 422,
    # Échanges inter-organisations (Docs/contracts/v1/README.md, US-029).
    "PRODUCER_UNAVAILABLE": 503,
    "PACKAGE_UNAVAILABLE": 410,
}

TITLES = {
    "VALIDATION_FAILED": "Requête invalide",
    "UNAUTHENTICATED": "Authentification requise",
    "ROLE_FORBIDDEN": "Action non autorisée pour ce rôle",
    "ORG_NOT_ACTIVE": "Organisation inactive",
    "ACCESS_DENIED": "Accès refusé",
    "NOT_FOUND": "Ressource introuvable",
    "CONFLICT": "Conflit",
    "IDEMPOTENCY_CONFLICT": "Clé d'idempotence déjà utilisée",
    "RATE_LIMITED": "Trop de tentatives",
    "TX_FAILED": "Transaction rejetée",
    "CHAIN_UNREACHABLE": "Registre indisponible",
    "MISP_UNREACHABLE": "MISP indisponible",
    "MISP_AUTHENTICATION_FAILED": "Authentification MISP refusée",
    "MISP_INVALID_RESPONSE": "Réponse MISP invalide",
    "INTERNAL": "Erreur interne",
    "SIGNATURE_INVALID": "Signature invalide",
    "CLOCK_SKEW": "Horloge hors fenetre",
    "REPLAY_DETECTED": "Requete deja utilisee",
    "PAYLOAD_TOO_LARGE": "Requete trop volumineuse",
    "STORAGE_QUOTA_EXCEEDED": "Quota de stockage atteint",
    "DISTRIBUTION_VIOLATION": "Diffusion d'origine non respectée",
    "PRODUCER_UNAVAILABLE": "Producteur injoignable",
    "PACKAGE_UNAVAILABLE": "Paquet indisponible",
}


class ProblemError(Exception):
    """Exception convertie en réponse problem+json."""

    def __init__(self, code: str, detail: str | None = None, *, headers: dict[str, str] | None = None,
                 errors: list[dict[str, str]] | None = None) -> None:
        super().__init__(code)
        if code not in STATUS:
            raise ValueError(f"code d'erreur inconnu : {code}")
        self.code = code
        self.detail = detail
        self.headers = headers or {}
        self.errors = errors


def new_correlation_id() -> str:
    return str(uuid.uuid4())


def problem_response(code: str, detail: str | None = None, *, instance: str | None = None,
                     correlation_id: str | None = None, headers: dict[str, str] | None = None,
                     errors: list[dict[str, str]] | None = None) -> JSONResponse:
    status = STATUS[code]
    correlation_id = correlation_id or new_correlation_id()
    body: dict[str, Any] = {
        "type": ERROR_BASE + code.lower().replace("_", "-"),
        "title": TITLES[code],
        "status": status,
        "code": code,
        "correlation_id": correlation_id,
    }
    if detail:
        body["detail"] = detail[:500]
    if instance:
        body["instance"] = instance
    if errors:
        body["errors"] = errors[:50]
    all_headers = {"Cache-Control": "no-store", "X-Correlation-Id": correlation_id, **(headers or {})}
    return JSONResponse(body, status_code=status, media_type="application/problem+json", headers=all_headers)
