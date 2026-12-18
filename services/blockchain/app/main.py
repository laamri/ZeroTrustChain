"""Service blockchain : santé, soumission de transactions signées (US-013) et lectures du registre (US-025).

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
from app.ledger.network import MAX_BLOCKS, NetworkReader
from app.ledger.reads import BYTES32, RegistryReader, _bytes32, _version
from app.ledger.timeline import TimelineReader
from ztc_auth.observability import install_observability, register_operator, state_counts

HEALTH_PATH = "/internal/chain/health"
TX_PATH = "/internal/chain/transactions"
PROOF_PATH = "/api/v1/chain/proofs/{publication_id}/versions/{version}"
HISTORY_PATH = "/api/v1/chain/proofs/{publication_id}/history"
ASSESSMENTS_PATH = PROOF_PATH + "/assessments"
TIMELINE_PATH = "/api/v1/chain/proofs/{publication_id}/timeline"
ORG_STATUS_PATH = "/api/v1/chain/organizations/{org_id}"
INDEX_PATH = "/internal/chain/index/publications"
NETWORK_PATH = "/api/v1/chain/network"
BLOCKS_PATH = "/api/v1/chain/blocks"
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
        with app.state.telemetry.flow("operation", operation_id):
            task = require_ledger().submit(operation_id, body, current_principal(request))
            app.state.telemetry.emit("publication_transaction", kind="publication", reference=body.get("publication_id"), state=task.state)
            app.state.telemetry.emit("transaction_observed", kind="transaction", reference=task.tx_hash, state=task.state)
        return JSONResponse(task.public(), status_code=202)

    @app.get(TX_PATH + "/{operation_id}")
    def get_transaction(operation_id: str, request: Request):
        current_principal(request)
        return require_ledger().get(_operation_id(operation_id, "/operation_id")).public()

    # ------------------------------------------------------------------ lectures (US-025)
    # Rôles et isolation : matrice des rôles (getProof, getHistory, getOrgStatus). Toute erreur de
    # lecture est un refus (NOT_FOUND / CHAIN_UNREACHABLE), jamais une réponse positive par défaut.
    @app.get(PROOF_PATH)
    def get_proof(publication_id: str, version: str, request: Request):
        current_principal(request)
        if not version.isdigit() or len(version) > 5:
            raise ProblemError("VALIDATION_FAILED", "Version : entier de 1 à 65535.",
                               errors=[{"pointer": "/version", "message": "1 à 65535"}])
        _bytes32(publication_id, "/publication_id"), _version(int(version))  # 422 avant toute lecture
        return RegistryReader(require_ledger()).proof(publication_id, int(version))

    @app.get(HISTORY_PATH)
    def get_history(publication_id: str, request: Request):
        current_principal(request)
        _bytes32(publication_id, "/publication_id")
        return RegistryReader(require_ledger()).history(publication_id)

    @app.get(ASSESSMENTS_PATH)
    def get_version_assessments(publication_id: str, version: str, request: Request):
        current_principal(request)
        if not re.fullmatch(r"[1-9][0-9]{0,4}", version) or int(version) > 65535:
            raise ProblemError("VALIDATION_FAILED", "Version : entier de 1 à 65535.")
        return RegistryReader(require_ledger()).assessments(publication_id, int(version))

    # US-041 : chronologie filtrée selon les droits courants de l'organisation appelante (jeton, jamais la requête).
    @app.get(TIMELINE_PATH)
    def get_timeline(publication_id: str, request: Request):
        principal = current_principal(request)
        _bytes32(publication_id, "/publication_id")
        if not isinstance(principal.org_id, str) or not BYTES32.fullmatch(principal.org_id.lower()):
            raise ProblemError("ROLE_FORBIDDEN", "Identité d'organisation non reconnue pour la chronologie.")
        return TimelineReader(require_ledger(), app.state.indexer, principal.org_id).timeline(publication_id)

    @app.get(ORG_STATUS_PATH)
    def get_org_status(org_id: str, request: Request):
        current_principal(request)
        _bytes32(org_id, "/org_id")
        return RegistryReader(require_ledger()).org_status(org_id)

    # ------------------------------------------------------------------ réseau (US-062)
    # Lecture seule pour tout utilisateur de l'organisation (matrice : getChainNetwork, listChainBlocks).
    @app.get(NETWORK_PATH)
    def get_network(request: Request):
        current_principal(request)
        return NetworkReader(require_ledger(), app.state.indexer).overview()

    @app.get(BLOCKS_PATH)
    def list_blocks(request: Request, limit: str = "10"):
        current_principal(request)
        if not limit.isdigit() or not 1 <= int(limit) <= MAX_BLOCKS:
            raise ProblemError("VALIDATION_FAILED", f"limit : entier de 1 à {MAX_BLOCKS}.",
                               errors=[{"pointer": "/limit", "message": f"1 à {MAX_BLOCKS}"}])
        return {"items": NetworkReader(require_ledger(), app.state.indexer).blocks(int(limit))}

    # ------------------------------------------------------------------ index (US-027 → US-030)
    @app.get(INDEX_PATH)
    def list_indexed_publications(request: Request, recipient: str | None = None):
        current_principal(request)
        if recipient is None:
            raise ProblemError("VALIDATION_FAILED", "Paramètre recipient obligatoire.",
                               errors=[{"pointer": "/recipient", "message": "org_id attendu"}])
        _bytes32(recipient, "/recipient")
        current = app.state.indexer
        if current is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Index des événements non configuré sur cette instance.")
        try:
            items = current.candidates(recipient)
            state = current.status()
        except Exception:  # noqa: BLE001 - index illisible : refus, jamais une liste vide trompeuse
            raise ProblemError("CHAIN_UNREACHABLE", "Index des événements illisible.") from None
        return {"items": items, "index": {"degraded": bool(state["degraded"]), "checkpoint": state["checkpoint"]}}

    telemetry = install_observability(app, data_dir=settings.data_dir, service="blockchain", organization=settings.org_slug)
    if ledger is not None:
        ledger.telemetry = telemetry
    def operations_probe():
        current, indexer = app.state.ledger, app.state.indexer
        state, head = ("unconfigured" if current is None else "down"), None
        try:
            current._require_chain_id()  # Fresh RPC, even when the deployment manifest is cached.
            head = int(current.w3.eth.block_number)
            current.ensure_ready()
            state = "up"
        except Exception:
            pass
        index = None
        if indexer is not None:
            observed = indexer.status()
            checkpoint = observed.get("checkpoint")
            confirmed_head = max(0, head - indexer.confirmations) if state == "up" else None
            lag = max(0, confirmed_head - checkpoint) if confirmed_head is not None and checkpoint is not None else None
            index = {"checkpoint": checkpoint, "head": head, "lag_blocks": lag,
                     "pending_notifications": observed.get("pending_notifications", 0),
                     "degraded": bool(observed.get("degraded") or state != "up" or lag is None or lag > 0)}
        return {"besu": state}, {"transactions": state_counts(settings.data_dir / "ledger.sqlite3", "tx_tasks")}, index
    register_operator(app, telemetry, prefix="/api/v1/chain", probe=operations_probe)
    return app


app = create_app()
