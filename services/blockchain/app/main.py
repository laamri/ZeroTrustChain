"""Squelette du service blockchain : route de santé uniquement, aucune logique métier.

Préfixes réservés à ce service (Docs/contracts/v1/api-owners.md) :
/api/v1/chain et /internal/chain. Les routes métier arrivent avec leurs stories.
"""
from __future__ import annotations

from fastapi import FastAPI

from app.config import SERVICE_NAME, load_settings

HEALTH_PATH = "/internal/chain/health"


def create_app() -> FastAPI:
    settings = load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    return app


app = create_app()
