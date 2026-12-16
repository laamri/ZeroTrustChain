"""Service CTI : contrôle d'accès commun et diagnostic de la liaison MISP."""
from __future__ import annotations

import threading

from fastapi import Body, Depends, FastAPI, Header, Query, Response
from pydantic import BaseModel, Field
from ztc_auth import ProblemError, current_principal, install_service_authz, require_same_org
from ztc_auth.service_tokens import Principal

from app.config import SERVICE_NAME, load_settings
from app.events import (
    DEFAULT_LIMIT, MAX_PAGE, UUID_PATTERN, EventQueryError, EventShapeError, detail, encode_cursor, page_request,
    parse_filters, summarize,
)
from app.creation import IDEMPOTENCY_KEY, CreationInvalid, event_uuid_for, parse_new_event, to_misp_event
from app.creation_store import CreationStore
from app.filtering import FilterRefused, build_filtered_event, parse_request
from app.imports import ImportInvalid, parse_import, to_import_event
from app.imports import ImportInvalid, parse_import, to_import_event
from app.enrichment import (
    EnrichmentInvalid, assign_uuids, attack_set, context_of, editable, fingerprint, operation_id, parse_enrichment,
)
from app.misp import MispAuthenticationError, MispInvalidResponse, MispUnavailable, PyMispAdapter
from app.misp_config import MispConfigError, MispConfigScopeError, MispConfigStore
from ztc_auth.observability import install_observability, register_operator, state_counts

HEALTH_PATH = "/internal/cti/health"
MISP_CONFIG_PATH = "/api/v1/cti/misp/config"
MISP_DIAGNOSTIC_PATH = "/api/v1/cti/misp/diagnostic"
EVENTS_PATH = "/api/v1/cti/events"
EVENT_PATH = "/api/v1/cti/events/{event_uuid}"
ENRICHMENTS_PATH = "/api/v1/cti/events/{event_uuid}/enrichments"
ATTACK_PATH = "/api/v1/cti/attack-techniques"
FILTERED_EVENTS_PATH = "/internal/cti/filtered-events"
MISP_IMPORTS_PATH = "/internal/cti/misp-imports"


class MispConfigUpdate(BaseModel):
    url: str = Field(min_length=8, max_length=512)
    secret_ref: str = Field(min_length=1, max_length=64)

    class Config:
        extra = "forbid"


def _assert_org(principal: Principal, org_id: str) -> None:
    require_same_org(principal, org_id)


def create_app() -> FastAPI:
    settings = load_settings()
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    # US-021 : le service sharing de la même organisation appelle /internal/cti/filtered-events avec un jeton
    # d'appelant signé par sa clé (publique dans CALLER_PUBLIC_KEY_DIR/sharing.pub).
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,),
                          allowed_callers=("sharing",))
    config_store = MispConfigStore(
        org_slug=settings.org_slug,
        org_id=settings.org_id,
        data_dir=settings.data_dir,
        secrets_dir=settings.misp_secrets_dir,
    )
    app.state.settings = settings
    app.state.misp_config_store = config_store
    adapter = PyMispAdapter(
        timeout_seconds=settings.misp_timeout_seconds,
        tls_verify=str(settings.misp_ca_bundle_file) if settings.misp_ca_bundle_file else settings.misp_tls_verify,
    )

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok", "organization": settings.org_slug}

    @app.get(MISP_CONFIG_PATH)
    def get_misp_config(principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            current = config_store.load()
        except MispConfigScopeError:
            raise ProblemError("ACCESS_DENIED", "Configuration MISP hors du périmètre de cette organisation.") from None
        except MispConfigError:
            raise ProblemError("CONFLICT", "Configuration MISP illisible ou invalide.") from None
        if current is None:
            return {"configured": False, "url": None, "secret_ref": None}
        return {"configured": True, "url": current.url, "secret_ref": current.secret_ref}

    @app.put(MISP_CONFIG_PATH)
    def update_misp_config(
        payload: MispConfigUpdate,
        principal: Principal = Depends(current_principal),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            updated = config_store.save(payload.url, payload.secret_ref)
        except MispConfigError as exc:
            raise ProblemError("VALIDATION_FAILED", str(exc)) from None
        return {"configured": True, "url": updated.url, "secret_ref": updated.secret_ref}

    def misp_connection() -> tuple[str, str]:
        """URL et clé du seul MISP de cette instance : jamais choisis à partir de la requête."""
        try:
            current = config_store.load()
            if current is None:
                raise ProblemError("CONFLICT", "Configuration MISP non définie.")
            return current.url, config_store.read_api_key(current.secret_ref)
        except MispConfigScopeError:
            raise ProblemError("ACCESS_DENIED", "Configuration MISP hors du périmètre de cette organisation.") from None
        except MispConfigError:
            raise ProblemError("VALIDATION_FAILED", "Configuration ou secret MISP indisponible.") from None

    def call_misp(operation):
        try:
            return operation()
        except MispUnavailable:
            raise ProblemError("MISP_UNREACHABLE", "L'instance MISP est indisponible.") from None
        except MispAuthenticationError:
            raise ProblemError("MISP_AUTHENTICATION_FAILED", "MISP a refusé la clé API configurée.") from None
        except (MispInvalidResponse, EventShapeError):
            raise ProblemError("MISP_INVALID_RESPONSE", "MISP a retourné une réponse inattendue.") from None

    @app.post(MISP_DIAGNOSTIC_PATH)
    def diagnose_misp(principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        url, api_key = misp_connection()
        result = call_misp(lambda: adapter.diagnose(url=url, api_key=api_key))
        return {"status": result.status, "url": url, "version": result.version}

    @app.get(EVENTS_PATH)
    def list_events(
        response: Response,
        principal: Principal = Depends(current_principal),
        cursor: str | None = Query(default=None, max_length=256),
        limit: int = Query(default=DEFAULT_LIMIT),
        q: str | None = Query(default=None),
        date_from: str | None = Query(default=None),
        date_to: str | None = Query(default=None),
        ioc_type: str | None = Query(default=None),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        try:
            filters = parse_filters(q, date_from, date_to, ioc_type)
            request = page_request(filters, limit, cursor)
        except EventQueryError as exc:
            raise ProblemError("VALIDATION_FAILED", str(exc)) from None
        url, api_key = misp_connection()

        def fetch() -> dict:
            raw = adapter.search_events(url=url, api_key=api_key, request=request)
            items = [summarize(item) for item in raw[: request.limit]]
            more = len(raw) >= request.limit and request.page < MAX_PAGE
            return {
                "items": items,
                "next_cursor": encode_cursor(filters, request.page + 1, request.limit) if more else None,
            }

        response.headers["Cache-Control"] = "no-store"
        return call_misp(fetch)

    creations = CreationStore(settings.data_dir)
    import_lock = threading.Lock()  # US-032 : une seule écriture d'import à la fois

    def created_view(raw: dict, event_uuid: str, replayed: bool) -> dict:
        view = summarize(raw)
        return {"uuid": event_uuid, "info": view["info"], "date": view["date"],
                "distribution": view["distribution"], "attribute_count": view["attribute_count"],
                "replayed": replayed}

    @app.post(EVENTS_PATH, status_code=201)
    def create_event(
        response: Response,
        payload: object = Body(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        principal: Principal = Depends(current_principal),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        if not idempotency_key or not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        try:
            new = parse_new_event(payload)
        except CreationInvalid as exc:
            raise ProblemError("VALIDATION_FAILED", "Événement refusé : rien n'a été créé.", errors=exc.errors) from None
        fingerprint = new.fingerprint()
        event_uuid = event_uuid_for(settings.org_id, idempotency_key)
        url, api_key = misp_connection()
        response.headers["Cache-Control"] = "no-store"
        response.headers["Location"] = EVENT_PATH.replace("{event_uuid}", event_uuid)
        with creations.lock:
            entry = creations.reserve(idempotency_key, event_uuid, fingerprint, principal.user_id)
            if entry.fingerprint != fingerprint:
                raise ProblemError("IDEMPOTENCY_CONFLICT", "Cette clé a déjà servi pour un autre contenu.")
            # Reprise (ou reprise après une coupure) : l'événement existe déjà dans MISP, on ne recrée rien.
            existing = call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid))
            if existing is not None:
                creations.mark_created(idempotency_key)
                response.status_code = 200
                return call_misp(lambda: created_view(existing, event_uuid, True))
            created = call_misp(lambda: adapter.create_event(url=url, api_key=api_key,
                                                             event=to_misp_event(new, event_uuid)))
            creations.mark_created(idempotency_key)
        return call_misp(lambda: created_view(created, event_uuid, False))

    def event_view(raw: dict) -> dict:
        view = detail(raw)
        view["context"] = context_of(view["attributes"])
        view["editable"] = editable(raw)
        return view

    @app.post(FILTERED_EVENTS_PATH)
    def filtered_event(response: Response, payload: object = Body(default=None),
                       principal: Principal = Depends(current_principal)) -> dict:
        """Vue partageable pour le service sharing (US-021). Jamais exposée au navigateur."""
        _assert_org(principal, settings.org_id)
        try:
            event_uuid, selected, include_tags, include_attack = parse_request(payload)
        except FilterRefused as exc:
            raise ProblemError(exc.code, exc.detail, errors=exc.errors) from None
        url, api_key = misp_connection()
        raw = call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid))
        if raw is None:
            raise ProblemError("NOT_FOUND", "Événement introuvable dans le MISP de cette organisation.")
        response.headers["Cache-Control"] = "no-store"
        try:
            return call_misp(lambda: build_filtered_event(raw, selected, include_tags=include_tags,
                                                          include_attack=include_attack))
        except FilterRefused as exc:
            raise ProblemError(exc.code, exc.detail, errors=exc.errors) from None

    @app.post(MISP_IMPORTS_PATH)
    def write_misp_import(response: Response, payload: object = Body(default=None),
                          principal: Principal = Depends(current_principal)) -> dict:
        """US-032 : écrit dans MISP le clair d'une réception vérifiée (appelé par sharing uniquement)."""
        _assert_org(principal, settings.org_id)
        try:
            request = parse_import(payload)
        except ImportInvalid as exc:
            raise ProblemError("VALIDATION_FAILED", "Import refusé : rien n'a été écrit.", errors=exc.errors) from None
        event_uuid, event = to_import_event(request, settings.org_id)
        url, api_key = misp_connection()
        response.headers["Cache-Control"] = "no-store"
        with import_lock:
            # Reprise après panne ou seconde demande : l'UUID déterministe retrouve l'événement déjà écrit.
            if call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid)) is not None:
                return {"misp_event_uuid": event_uuid, "already_imported": True}
            call_misp(lambda: adapter.create_event(url=url, api_key=api_key, event=event))
        return {"misp_event_uuid": event_uuid, "already_imported": False}

    @app.get(ATTACK_PATH)
    def list_attack_techniques(response: Response, principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        attack = attack_set()
        response.headers["Cache-Control"] = "private, max-age=3600"
        return {"dataset": attack.dataset, "version": attack.version, "revision": attack.revision,
                "techniques": [{"id": tid, "name": name} for tid, name in sorted(attack.techniques.items())]}

    @app.post(ENRICHMENTS_PATH, status_code=201)
    def enrich_event(
        event_uuid: str,
        response: Response,
        payload: object = Body(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        principal: Principal = Depends(current_principal),
    ) -> dict:
        _assert_org(principal, settings.org_id)
        if not UUID_PATTERN.fullmatch(event_uuid):
            raise ProblemError("VALIDATION_FAILED", "Identifiant d'événement invalide.")
        if not idempotency_key or not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        try:
            attributes = parse_enrichment(payload)
        except EnrichmentInvalid as exc:
            raise ProblemError("VALIDATION_FAILED", "Enrichissement refusé : rien n'a été ajouté.", errors=exc.errors) from None
        event_uuid = event_uuid.lower()
        digest = fingerprint([{"event": event_uuid}, *attributes])
        attributes = assign_uuids(attributes, settings.org_id, idempotency_key)
        url, api_key = misp_connection()
        response.headers["Cache-Control"] = "no-store"
        with creations.lock:
            entry = creations.reserve(f"enrich:{idempotency_key}", operation_id(settings.org_id, idempotency_key),
                                      digest, principal.user_id)
            if entry.fingerprint != digest:
                raise ProblemError("IDEMPOTENCY_CONFLICT", "Cette clé a déjà servi pour un autre contenu.")
            raw = call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid))
            if raw is None:
                raise ProblemError("NOT_FOUND", "Événement introuvable dans le MISP de cette organisation.")
            if not editable(raw):
                raise ProblemError("ACCESS_DENIED", "Événement reçu d'une autre organisation : il ne peut pas être modifié ici.")
            existing = call_misp(lambda: detail(raw))["attributes"]
            present = {a["uuid"] for a in existing}
            # MISP refuse un attribut identique (type, valeur) dans le même événement : déjà documenté, on n'ajoute rien.
            same = {(a["type"], a["value"]) for a in existing}
            missing = [a for a in attributes if a["uuid"] not in present and (a["type"], a["value"]) not in same]
            if missing:
                call_misp(lambda: adapter.add_attributes(url=url, api_key=api_key, event_uuid=event_uuid,
                                                         attributes=missing))
            creations.mark_created(f"enrich:{idempotency_key}")
        # Contexte calculé localement (attributs existants + ajoutés) : pas de relecture MISP supplémentaire.
        context = context_of(existing + missing)
        if not missing:
            response.status_code = 200
        return {"event_uuid": event_uuid, "added": len(missing), "replayed": not missing, "context": context}

    @app.get(EVENT_PATH)
    def get_event(event_uuid: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        _assert_org(principal, settings.org_id)
        if not UUID_PATTERN.fullmatch(event_uuid):
            raise ProblemError("VALIDATION_FAILED", "Identifiant d'événement invalide.")
        url, api_key = misp_connection()
        raw = call_misp(lambda: adapter.get_event(url=url, api_key=api_key, event_uuid=event_uuid.lower()))
        if raw is None:
            raise ProblemError("NOT_FOUND", "Événement introuvable dans le MISP de cette organisation.")
        response.headers["Cache-Control"] = "no-store"
        return call_misp(lambda: event_view(raw))

    telemetry = install_observability(app, data_dir=settings.data_dir, service="cti", organization=settings.org_slug)
    def operations_probe():
        state = "down"
        try:
            url, key = misp_connection()
            state = "up" if adapter.diagnose(url=url, api_key=key).status == "connected" else "down"
        except ProblemError as exc:
            state = "unconfigured" if exc.code == "CONFLICT" else "down"
        except Exception:
            pass
        return {"misp": state}, {"misp_writes": state_counts(creations.path, "creations")}, None
    register_operator(app, telemetry, prefix="/api/v1/cti", probe=operations_probe)
    return app


app = create_app()
