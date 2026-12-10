"""Service blockchain : santé et soumission de transactions signées (US-013).

Toutes les routes autres que la santé passent par le contrôle d'accès commun (libs/ztc_auth).
Les routes /internal/chain/transactions n'acceptent que des **services appelants** de la même
organisation (jeton Ed25519 par appelant, US-013) ; aucun utilisateur ne peut les appeler.

Préfixes réservés à ce service (Docs/contracts/v1/api-owners.md) : /api/v1/chain et /internal/chain.
"""
from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager

from fastapi import Body, FastAPI, Header, Request
from fastapi.responses import JSONResponse
from ztc_auth import ProblemError, install_service_authz
from ztc_auth.fastapi_support import current_principal

from app.config import SERVICE_NAME, load_settings
from app.ledger import build_ledger
from app.ledger.indexer import build_indexer

HEALTH_PATH = "/internal/chain/health"
TX_PATH = "/internal/chain/transactions"
OPERATION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
log = logging.getLogger("ztc.blockchain")


def _operation_id(value: str | None, pointer: str) -> str:
    if value is None or not OPERATION_ID.fullmatch(value):
        raise ProblemError("VALIDATION_FAILED", "operation_id attendu : UUID v4 en minuscules.",
                           errors=[{"pointer": pointer, "message": "UUID v4 attendu"}])
    return value


def create_app() -> FastAPI:
    settings = load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    ledger = build_ledger(settings)  # None si RPC/manifeste non configurés ; ConfigError si clé invalide
    indexer = build_indexer(settings, ledger)  # US-027 : index local des événements confirmés
    stop = threading.Event()

    def poll() -> None:  # suivi des reçus en arrière-plan : submitted → confirmed | reverted
        while not stop.wait(settings.receipt_poll_seconds):
            try:
                app.state.ledger.poll_once()
            except Exception as exc:  # noqa: BLE001 - jamais de détail réseau dans les journaux
                log.warning("suivi des reçus interrompu : %s", type(exc).__name__)
            if indexer is not None:
                try:
                    indexer.catch_up(max_batches=20)
                except Exception as exc:  # noqa: BLE001 - checkpoint conservé, état dégradé dans l'index
                    log.warning("index des événements dégradé : %s", getattr(exc, "code", type(exc).__name__))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        thread = None
        if ledger is not None:
            thread = threading.Thread(target=poll, name="receipt-poller", daemon=True)
            thread.start()
        yield
        stop.set()
        if thread is not None:
            thread.join(timeout=5)

    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    # Middleware partagé (US-009) : jeton de la passerelle pour les utilisateurs, jeton d'appelant
    # (US-013) pour les routes service:*, rôles de la matrice versionnée, refus par défaut.
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,),
                          allowed_callers=settings.allowed_callers)
    app.state.ledger = ledger
    app.state.indexer = indexer

    def require_ledger():
        current = app.state.ledger
        if current is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Adaptateur de registre non configuré sur cette instance.")
        return current

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    @app.post(TX_PATH, status_code=202)
    def submit_transaction(request: Request, body: dict = Body(...),
                           idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
        operation_id = _operation_id(idempotency_key, "/headers/Idempotency-Key")
        task = require_ledger().submit(operation_id, body, current_principal(request))
        return JSONResponse(task.public(), status_code=202)

    @app.get(TX_PATH + "/{operation_id}")
    def get_transaction(operation_id: str, request: Request):
        current_principal(request)
        return require_ledger().get(_operation_id(operation_id, "/operation_id")).public()

    return app


app = create_app()
