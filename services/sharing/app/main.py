"""Squelette du service sharing : route de santé, aucune logique métier ;
toutes les autres routes passent par le contrôle d'accès commun (libs/ztc_auth).

Préfixes réservés à ce service (Docs/contracts/v1/api-owners.md) :
/api/v1/sharing, /exchange/v1 et /internal/sharing. Les routes métier arrivent avec leurs stories.
"""
from __future__ import annotations

from fastapi import FastAPI
from ztc_auth import install_service_authz

from app.config import SERVICE_NAME, load_settings
from app.storage import PacketStore

HEALTH_PATH = "/internal/sharing/health"


def create_app() -> FastAPI:
    settings = load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    # Middleware partagé (US-009) : jeton de service de la passerelle de l'organisation, rôles
    # de la matrice versionnée, refus par défaut. Lève AuthConfigError si ORG_ID est invalide.
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,))
    # Stockage privé des paquets (US-024) sur le volume du service ; aucune route ne le sert.
    # Au démarrage, les écritures interrompues sont effacées : elles n'ont jamais été disponibles.
    app.state.packet_store = PacketStore(settings.data_dir)
    app.state.packet_store.recover()

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    return app


app = create_app()
