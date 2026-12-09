"""Service sharing : annuaire authentifié (US-020), brouillons (US-021) et stockage privé (US-024).

Préfixes réservés à ce service (Docs/contracts/v1/api-owners.md) :
/api/v1/sharing, /exchange/v1 et /internal/sharing. Toutes les routes hors santé passent par le
contrôle d'accès commun (libs/ztc_auth).
"""
from __future__ import annotations

import sqlite3

from fastapi import Body, Depends, FastAPI, Header, Response
from ztc_auth import ProblemError, current_principal, install_service_authz
from ztc_auth.service_tokens import Principal

from app import schemas
from app.config import SERVICE_NAME, load_settings
from app.cti_client import CtiClient
from app.directory import DirectoryUnavailable, RecipientRejected, directory_from_env
from app.drafts import UUID4, DraftInvalid, DraftStore, parse_draft_request
from app.storage import PacketStore
from app.directory import DirectoryClient, register as register_directory

HEALTH_PATH = "/internal/sharing/health"
DRAFTS_PATH = "/api/v1/sharing/drafts"
DRAFT_PATH = DRAFTS_PATH + "/{draft_id}"
PREVIEW_PATH = DRAFT_PATH + "/preview"


def create_app(*, cti=None, directory=None, directory_transport=None) -> FastAPI:
    settings = load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    # Middleware partagé (US-009) : jeton de service de la passerelle de l'organisation, rôles
    # de la matrice versionnée, refus par défaut. Lève AuthConfigError si ORG_ID est invalide.
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,))
    # Stockage privé des paquets (US-024) sur le volume du service ; aucune route ne le sert.
    # Au démarrage, les écritures interrompues sont effacées : elles n'ont jamais été disponibles.
    app.state.packet_store = PacketStore(settings.data_dir)
    app.state.packet_store.recover()
    app.state.key_directory = DirectoryClient(settings, transport=directory_transport)
    register_directory(app, app.state.key_directory)

    @app.middleware("http")
    async def directory_headers(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/v1/sharing/directory"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    drafts = app.state.drafts = DraftStore(settings.data_dir)
    app.state.cti = cti if cti is not None else CtiClient.from_env(settings.org_slug, settings.data_dir)
    app.state.directory = directory if directory is not None else (
        app.state.key_directory if settings.directory is not None else directory_from_env(settings.org_id))

    def owned(draft_id: str, principal: Principal) -> None:
        if not UUID4.fullmatch(draft_id):
            raise ProblemError("NOT_FOUND")
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    @app.post(DRAFTS_PATH, status_code=201)
    def create_draft(response: Response, payload: object = Body(default=None),
                     idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                     principal: Principal = Depends(current_principal)) -> dict:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")
        if not idempotency_key or not UUID4.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        try:
            request = parse_draft_request(payload, settings.org_id)
        except DraftInvalid as exc:
            raise ProblemError("VALIDATION_FAILED", "Brouillon invalide.", errors=exc.errors) from None

        def replay() -> dict | None:
            known = drafts.by_operation(idempotency_key)
            if known is None:
                return None
            if known[0] != request.fingerprint():
                raise ProblemError("IDEMPOTENCY_CONFLICT", "Cette clé a déjà servi pour un autre brouillon.")
            response.status_code = 200
            response.headers["Idempotency-Replayed"] = "true"
            return known[1]

        if (done := replay()) is not None:
            return done

        # 1. Destinataires : uniquement des clés de chiffrement vérifiées dans l'annuaire (échec fermé).
        verified, errors = [], []
        for i, org_id in enumerate(request.recipients):
            try:
                key = app.state.directory.verify(org_id)
            except RecipientRejected as exc:
                errors.append({"pointer": f"/recipients/{i}", "message": str(exc)})
            except DirectoryUnavailable as exc:
                errors.append({"pointer": f"/recipients/{i}", "message": f"clé non vérifiable : {exc}"})
            else:
                verified.append({"org_id": key.org_id, "display_name": key.display_name, "kid": key.kid,
                                 "fingerprint_sha256": key.fingerprint_sha256})
        if errors:
            raise ProblemError("VALIDATION_FAILED", "Destinataire sans clé de chiffrement vérifiée : "
                               "aucun brouillon n'a été préparé.", errors=errors)

        # 2. Instantané filtré par CTI (règles de diffusion ADR-001 D4), figé dans le brouillon.
        if app.state.cti is None:
            raise ProblemError("MISP_UNREACHABLE", "Service CTI non configuré pour cette organisation.")
        snapshot = app.state.cti.filtered_event(request.cti_request())
        if schemas.errors("filtered-event.schema.json", snapshot) or snapshot.get("source_event_uuid") != request.source_event_uuid \
                or [a["uuid"] for a in snapshot["Event"]["Attribute"]] != list(request.selected_attribute_uuids):
            raise ProblemError("INTERNAL", "Vue filtrée non conforme : aucun brouillon n'a été préparé.")

        # 3. Enregistrement : une seule création par clé, même en cas de requêtes simultanées.
        with drafts.lock:
            if (done := replay()) is not None:
                return done
            try:
                document = drafts.create(request, idempotency_key, principal.user_id, snapshot, verified)
            except LookupError as exc:
                raise ProblemError("NOT_FOUND", str(exc)) from None
            except ValueError as exc:
                raise ProblemError("CONFLICT", str(exc)) from None
            except sqlite3.IntegrityError:
                raise ProblemError("CONFLICT", "Brouillon concurrent pour la même version.") from None
        if schemas.errors("draft.schema.json", document):
            raise ProblemError("INTERNAL", "Brouillon non conforme au contrat.")
        response.headers["Location"] = f"{DRAFTS_PATH}/{document['draft_id']}"
        response.headers["Idempotency-Replayed"] = "false"
        return document

    @app.get(DRAFT_PATH)
    def get_draft(draft_id: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        owned(draft_id, principal)
        document = drafts.get(draft_id)
        if document is None:
            raise ProblemError("NOT_FOUND", "Brouillon introuvable.")
        response.headers["Cache-Control"] = "no-store"
        return document

    @app.get(PREVIEW_PATH)
    def preview_draft(draft_id: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        """Aperçu exact de ce qui sera chiffré : instantané figé et clés retenues (US-021)."""
        owned(draft_id, principal)
        found = drafts.preview(draft_id)
        if found is None:
            raise ProblemError("NOT_FOUND", "Brouillon introuvable.")
        response.headers["Cache-Control"] = "no-store"
        return {"draft": found["draft"], "filtered_event": found["snapshot"],
                "snapshot_sha256": "0x" + found["snapshot_sha256"], "recipients": found["recipients"]}

    return app


app = create_app()
