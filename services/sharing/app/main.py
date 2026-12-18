"""Service sharing : brouillons (US-021), stockage privé (US-024), annuaire (US-020) et publication (US-026).

Préfixes réservés à ce service (Docs/contracts/v1/api-owners.md) :
/api/v1/sharing, /exchange/v1 et /internal/sharing. Toutes les routes hors santé passent par le
contrôle d'accès commun (libs/ztc_auth).
"""
from __future__ import annotations

import os
import threading
import sqlite3

from fastapi import Body, Depends, FastAPI, Header, Request, Response
from fastapi.responses import StreamingResponse
from ztc_auth import ProblemError, current_principal, install_service_authz
from ztc_auth.exchange import ExchangeAuthenticator, NonceStore, current_exchange_caller, install_exchange_auth
from ztc_auth.problems import STATUS, TITLES
from ztc_auth.service_tokens import Principal

from app import schemas
from app import assessments as assessment_api
from app.assessment_view import AssessmentView, BASE as ASSESSMENT_VIEW_PATH
from app.config import SERVICE_NAME, load_settings
from app.cti_client import CtiClient, sharing_caller_issuer
from app.directory import DirectoryRefused, DirectoryUnavailable, RecipientRejected, directory_from_env
from app import exchange as exchange_api
from app.exchange import ChainReader, DirectorySigningKeys, ExchangeService, UnconfiguredChain
from app.catalog import Catalog, parse_query
from app.receptions import ExchangeClient, Receiver, ReceptionStore, keyring_from_env, public as reception_view
from app.drafts import UUID4, DraftInvalid, DraftStore, parse_draft_request
from app.corrections import Corrections, reference as correction_reference
from app.publications import HttpLedger, Publisher, RecoveryWorker, UnconfiguredLedger
from app.storage import PacketStore
from app.withdrawals import BYTES32 as PUBLICATION_ID, WithdrawalStore, Withdrawer, parse_request as parse_withdrawal
from app.recipient_access import AccessStore, RecipientAccess, parse_recipients, reference as recipient_reference
from app.provisioned_directory import DirectoryClient, register as register_directory
from ztc_auth.observability import install_observability, register_operator, state_counts

HEALTH_PATH = "/internal/sharing/health"
DRAFTS_PATH = "/api/v1/sharing/drafts"
DRAFT_PATH = DRAFTS_PATH + "/{draft_id}"
PREVIEW_PATH = DRAFT_PATH + "/preview"
PUBLISH_PATH = DRAFT_PATH + "/publish"
RETRY_PATH = DRAFT_PATH + "/retry"
DIRECTORY_PATH = "/api/v1/sharing/directory"
KEY_PATH = "/api/v1/sharing/encryption-key"
CATALOG_PATH = "/api/v1/sharing/catalog"
CATALOG_ENTRY_PATH = CATALOG_PATH + "/{publication_id}/versions/{version}"
RECEPTIONS_PATH = "/api/v1/sharing/receptions"
RECEPTION_RETRY_PATH = RECEPTIONS_PATH + "/{import_id}/retry"
RECEPTION_PATH = RECEPTIONS_PATH + "/{import_id}"
RECEPTION_PREVIEW_PATH = RECEPTION_PATH + "/preview"
RECEPTION_IMPORT_PATH = RECEPTION_PATH + "/import"
RECEPTION_COMPARISON_PATH = RECEPTION_PATH + "/comparison"
PUBLICATION_PATH = "/api/v1/sharing/publications/{publication_id}"
WITHDRAW_PATH = PUBLICATION_PATH + "/versions/{version}/withdraw"
WITHDRAWAL_PATH = PUBLICATION_PATH + "/withdrawal"
RECIPIENTS_PATH = PUBLICATION_PATH + "/versions/{version}/recipients"

CORRECTION_PATH = PUBLICATION_PATH + "/versions/{version}/correction"
# Jeton aud=ztc:admin émis par la passerelle pour declareOwnEncryptionKey uniquement (US-020).
DELEGATION_HEADER = "X-ZTC-Admin-Delegation"


def ledger_from_env(org_slug: str, data_dir):
    """Service blockchain de la même organisation (CHAIN_URL) ; sans lui, toute publication échoue proprement."""
    url = os.environ.get("CHAIN_URL", "").strip()
    if not url:
        return UnconfiguredLedger()
    return HttpLedger(url, sharing_caller_issuer(org_slug, data_dir))


def chain_from_env(org_slug: str, data_dir):
    """Lectures du registre (US-025) par le service blockchain de la même organisation (CHAIN_URL)."""
    url = os.environ.get("CHAIN_URL", "").strip()
    if not url:
        return UnconfiguredChain()
    return ChainReader(url, sharing_caller_issuer(org_slug, data_dir))


def chain_id_from_env() -> int:
    raw = os.environ.get("CHAIN_ID", "20261").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else 20261


def create_app(*, cti=None, directory=None, directory_transport=None, ledger=None, chain=None,
               exchange_transport=None, keyring=None) -> FastAPI:
    settings = load_settings()  # lève ConfigError : le conteneur s'arrête au lieu de tourner mal configuré
    app = FastAPI(title=f"ZeroTrustChain {SERVICE_NAME}", docs_url=None, redoc_url=None, openapi_url=None)
    # Middleware partagé (US-009) : jeton de service de la passerelle de l'organisation, rôles
    # de la matrice versionnée, refus par défaut. Lève AuthConfigError si ORG_ID est invalide.
    # /exchange/v1 n'est pas servi aux utilisateurs : il est authentifié plus bas par les requêtes signées
    # entre organisations (US-028), installées obligatoirement avec ce délégué (US-029).
    install_service_authz(app, service=SERVICE_NAME, org_slug=settings.org_slug, public_paths=(HEALTH_PATH,),
                          delegated_prefixes=(exchange_api.PREFIX,))
    # Stockage privé des paquets (US-024) sur le volume du service ; aucune route ne le sert.
    # Au démarrage, les écritures interrompues sont effacées : elles n'ont jamais été disponibles.
    app.state.packet_store = PacketStore(settings.data_dir)
    app.state.packet_store.recover()
    app.state.key_directory = DirectoryClient(settings, transport=directory_transport)
    register_directory(app, app.state.key_directory)

    @app.middleware("http")
    async def directory_headers(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith((DIRECTORY_PATH, KEY_PATH)):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    drafts = app.state.drafts = DraftStore(settings.data_dir)
    app.state.cti = cti if cti is not None else CtiClient.from_env(settings.org_slug, settings.data_dir)
    app.state.directory = directory if directory is not None else (
        app.state.key_directory if settings.directory is not None else directory_from_env(settings.org_id))
    # US-026 : flux de publication ; il lit l'annuaire et le registre au moment de l'exécution.
    app.state.publisher = Publisher(
        drafts, app.state.packet_store, _Late(app, "directory"),
        ledger if ledger is not None else ledger_from_env(settings.org_slug, settings.data_dir),
        org_id=settings.org_id)
    # US-037 : reprise automatique des publications interrompues (0 = désactivée).
    recovery_interval = float(os.environ.get("PUBLICATION_RECOVERY_INTERVAL", "30") or 0)
    app.state.recovery = RecoveryWorker(app.state.publisher, interval_s=recovery_interval or 30.0)
    if recovery_interval > 0:
        app.add_event_handler("startup", app.state.recovery.start_thread)
        app.add_event_handler("shutdown", app.state.recovery.stop)
    # US-029 : API d'échange producteur. Signature, nonce et statut du demandeur (US-028), puis droits
    # de la version relus dans le registre avant toute transmission.
    app.state.chain = chain if chain is not None else chain_from_env(settings.org_slug, settings.data_dir)
    app.state.corrections = Corrections(drafts, _Late(app, "chain"), org_id=settings.org_id)
    app.state.publisher.correction_guard = app.state.corrections.before_submit
    app.state.catalog = Catalog(org_id=settings.org_id, chain=_Late(app, "chain"), directory=_Late(app, "directory"))
    # US-031 : réception (client d'échange signé, vérification avant affichage).
    app.state.receiver = Receiver(
        org_id=settings.org_id, store=ReceptionStore(settings.data_dir), chain=_Late(app, "chain"),
        directory=_Late(app, "directory"),
        client=ExchangeClient(lambda: app.state.directory.request_signer(), transport=exchange_transport,
                              ca_file=os.environ.get("EXCHANGE_CA_FILE", "").strip() or None),
        keyring=keyring or keyring_from_env(settings.org_id), cti=lambda: app.state.cti)
    app.state.assessments = assessment_api.Assessments(settings.data_dir, org_id=settings.org_id,
        chain=_Late(app, "chain"), directory=_Late(app, "directory"), receiver=_Late(app, "receiver"),
        ledger=lambda: app.state.publisher.ledger)
    app.state.assessment_view = AssessmentView(org_id=settings.org_id, chain=_Late(app, "chain"),
        directory=_Late(app, "directory"), client=app.state.receiver.client,
        keyring=lambda: app.state.receiver.keyring(), own=_Late(app, "assessments"))
    app.state.recipient_access = RecipientAccess(
        store=AccessStore(settings.data_dir), packets_store=app.state.packet_store,
        chain=_Late(app, "chain"), directory=_Late(app, "directory"),
        ledger=lambda: app.state.publisher.ledger, keyring=lambda: app.state.receiver.keyring(), org_id=settings.org_id)
    app.state.exchange = ExchangeService(org_id=settings.org_id, store=app.state.packet_store,
                                         chain=_Late(app, "chain"), recipient_access=app.state.recipient_access)
    install_exchange_auth(app, ExchangeAuthenticator(
        chain_id=chain_id_from_env(), self_org_id=settings.org_id,
        keys=DirectorySigningKeys(_Late(app, "directory")), registry=_Late(app, "chain"),
        nonces=NonceStore(settings.data_dir / "exchange-nonces.sqlite3")), prefix=exchange_api.PREFIX)

    def ensure_self_active(action: str) -> None:
        """US-035 : statut courant de notre organisation dans le registre, relu à chaque action (aucun cache).

        Registre illisible : on laisse passer, car PublicationRegistry (requireActivePublisher) et l'API d'échange
        du producteur (ORG_NOT_ACTIVE, US-028) appliquent le statut de toute façon ; ici on refuse au plus tôt.
        """
        try:
            status = app.state.chain.status(settings.org_id)
        except ProblemError:
            return
        if status != "active":
            raise ProblemError("ORG_NOT_ACTIVE", f"Organisation suspendue dans le registre : impossible de {action}.")

    app.state.ensure_self_active = ensure_self_active
    # US-039 : retrait par le producteur, via la même transaction que la publication (service blockchain).
    app.state.withdrawer = Withdrawer(WithdrawalStore(settings.data_dir), lambda: app.state.publisher.ledger,
                                      _Late(app, "chain"), org_id=settings.org_id)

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

        if request.previous is not None:
            app.state.corrections.check(request.previous, request.source_event_uuid, request.recipients)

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
            if request.previous is not None:
                app.state.corrections.check(request.previous, request.source_event_uuid, request.recipients)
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
        app.state.telemetry.bind("draft", document["draft_id"])
        app.state.telemetry.emit("draft_prepared", kind="draft", reference=document["draft_id"])
        return document

    @app.get(DRAFT_PATH)
    def get_draft(draft_id: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        owned(draft_id, principal)
        if drafts.get(draft_id) is None:
            raise ProblemError("NOT_FOUND", "Brouillon introuvable.")
        app.state.publisher.refresh(draft_id)  # US-026 : une tâche soumise avance à la lecture
        document = drafts.get(draft_id)
        response.headers["Cache-Control"] = "no-store"
        operation = drafts.publish_operation(draft_id)
        if operation:
            response.headers["X-Correlation-Id"] = operation
        return document

    @app.post(PUBLISH_PATH, status_code=202)
    def publish_draft(draft_id: str, response: Response,
                      idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                      principal: Principal = Depends(current_principal)) -> dict:
        """Lance la publication (US-026). Une seule publication logique par brouillon : une seconde
        validation, avec la même clé ou une autre, renvoie la même tâche sans rien relancer."""
        owned(draft_id, principal)
        if not idempotency_key or not UUID4.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        if drafts.publish_operation(draft_id) is None:  # nouvelle publication seulement ; une reprise reste lisible
            ensure_self_active("publier")
        try:
            claimed = drafts.claim_publication(draft_id, idempotency_key)
        except LookupError:
            raise ProblemError("IDEMPOTENCY_CONFLICT", "Cette clé a déjà servi pour un autre brouillon.") from None
        if claimed is None:
            raise ProblemError("NOT_FOUND", "Brouillon introuvable.")
        _, started = claimed
        if started:
            app.state.publisher.start(draft_id)
        document = drafts.get(draft_id)
        response.headers["Idempotency-Replayed"] = str(not started).lower()
        response.headers["X-Correlation-Id"] = drafts.publish_operation(draft_id)
        response.headers["Location"] = f"{DRAFTS_PATH}/{draft_id}"
        response.headers["Cache-Control"] = "no-store"
        if schemas.errors("draft.schema.json", document):
            raise ProblemError("INTERNAL", "Tâche de publication non conforme au contrat.")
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

    # ------------------------------------------------------------ annuaire et clé de chiffrement (US-020)
    def own_org(principal: Principal) -> None:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")

    def relay_refusal(exc: DirectoryRefused) -> ProblemError:
        """Code du contrat relayé tel quel ; un échec d'authentification inter-organisations n'est pas
        présenté au navigateur comme une session expirée."""
        if exc.code in ("UNAUTHENTICATED", "SIGNATURE_INVALID", "CLOCK_SKEW", "REPLAY_DETECTED") or exc.code not in STATUS:
            return ProblemError("ACCESS_DENIED", f"Annuaire du coordinateur : requête refusée ({exc.code or exc.status}).")
        return ProblemError(exc.code, "Annuaire du coordinateur : " + TITLES.get(exc.code, exc.code).lower() + ".")

    def unavailable(exc: DirectoryUnavailable) -> ProblemError:
        return ProblemError("CHAIN_UNREACHABLE", f"Annuaire des clés : {exc}.")

    @app.get(DIRECTORY_PATH)
    def list_directory(response: Response, principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        try:
            result = app.state.directory.listing()
        except DirectoryUnavailable as exc:
            raise unavailable(exc) from None
        except DirectoryRefused as exc:
            raise relay_refusal(exc) from None
        response.headers["Cache-Control"] = "no-store"
        return result

    @app.get(KEY_PATH)
    def own_encryption_key(response: Response, principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        try:
            own = app.state.directory.own_key()
            entry = app.state.directory.own_entry()
        except DirectoryUnavailable as exc:
            raise unavailable(exc) from None
        except DirectoryRefused as exc:
            raise relay_refusal(exc) from None
        result = {"kid": own.kid, "alg": "RSA-OAEP-256", "fingerprint_sha256": own.fingerprint_sha256,
                  "public_key_pem": own.public_key_pem, "published": False}
        if entry is not None:
            if entry.get("fingerprint_sha256") != own.fingerprint_sha256:
                raise ProblemError("CONFLICT", "La clé publiée sous ce kid diffère de la clé locale.")
            result.update(published=True, not_before=entry.get("not_before"),
                          publisher_account=entry.get("publisher_account"))
        response.headers["Cache-Control"] = "no-store"
        return result

    @app.post(KEY_PATH, status_code=201)
    def declare_encryption_key(response: Response, command: dict | None = Body(default=None),
                               idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                               delegation: str | None = Header(default=None, alias=DELEGATION_HEADER),
                               principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        if command is not None and (set(command) != {'previous_kid'} or not isinstance(command['previous_kid'],str)
                                    or not re.fullmatch('[a-z0-9-]{3,64}',command['previous_kid'])):
            raise ProblemError('VALIDATION_FAILED')
        previous_kid = command['previous_kid'] if command else None
        if not idempotency_key or not UUID4.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        if not delegation:
            raise ProblemError("INTERNAL", "Jeton de délégation de la passerelle absent.")
        try:
            if isinstance(app.state.directory, DirectoryClient):
                entry, replayed = app.state.directory.publish(principal, f"Bearer {delegation}", idempotency_key, previous_kid)
            else:
                if previous_kid is None:
                    entry, replayed = app.state.directory.declare(idempotency_key, delegation)
                else:
                    entry, replayed = app.state.directory.declare(idempotency_key, delegation, previous_kid)
        except DirectoryUnavailable as exc:
            raise unavailable(exc) from None
        except DirectoryRefused as exc:
            raise relay_refusal(exc) from None
        response.headers["Idempotency-Replayed"] = str(replayed).lower()
        response.headers["Cache-Control"] = "no-store"
        return entry

    # ------------------------------------------------------------ catalogue (US-030)
    @app.get(CATALOG_PATH)
    def list_catalog(response: Response, principal: Principal = Depends(current_principal),
                     producer: str | None = None, status: str | None = None, limit: str | None = None,
                     cursor: str | None = None) -> dict:
        # Organisation du jeton uniquement (Catalog.org_id = ORG_ID du service, égal à celui du jeton vérifié).
        query = parse_query(producer, status, limit, cursor)
        response.headers["Cache-Control"] = "no-store"
        return app.state.catalog.list(**query)

    @app.get(CATALOG_ENTRY_PATH)
    def get_catalog_entry(publication_id: str, version: str, response: Response,
                          principal: Principal = Depends(current_principal)) -> dict:
        response.headers["Cache-Control"] = "no-store"
        return app.state.catalog.entry(publication_id, version)

    # ------------------------------------------------------------ réception (US-031)
    @app.post(RETRY_PATH, status_code=202)
    def retry_publication(draft_id: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        """US-037 : relance habilitée d'une publication en échec, ou revérification d'un paquet indisponible.
        Ne resoumet jamais une preuve confirmée ; une transaction rejetée repart d'une nouvelle opération."""
        owned(draft_id, principal)
        document = drafts.get(draft_id)
        if document is None:
            raise ProblemError("NOT_FOUND", "Brouillon introuvable.")
        if document["state"] not in ("failed", "unavailable"):
            raise ProblemError("CONFLICT", "Seule une publication en échec ou indisponible peut être relancée.")
        if document["state"] == "failed":
            ensure_self_active("relancer une publication")
        publisher = app.state.publisher
        if publisher.background:
            threading.Thread(target=publisher.resume, args=(draft_id,), kwargs={"manual": True},
                             name=f"retry-{draft_id[:8]}", daemon=True).start()
        else:
            publisher.resume(draft_id, manual=True)
        response.headers["Location"] = f"{DRAFTS_PATH}/{draft_id}"
        response.headers["Cache-Control"] = "no-store"
        return drafts.get(draft_id)

    @app.post(RECEPTIONS_PATH, status_code=202)
    def start_reception(response: Response, body: dict = Body(...), principal: Principal = Depends(current_principal),
                        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")) -> dict:
        existing = app.state.receiver.store.by_operation(idempotency_key or "")
        if existing is None or existing["state"] in ("discovered", "fetched"):
            ensure_self_active("obtenir une nouvelle transmission")
        view, replayed = app.state.receiver.start(principal, idempotency_key, body)
        response.headers["Idempotency-Replayed"] = "true" if replayed else "false"
        response.headers["Location"] = RECEPTIONS_PATH + "/" + view["import_id"]
        if schemas.errors("import.schema.json", view):
            raise ProblemError("INTERNAL", "Tâche de réception non conforme au contrat.")
        return view

    @app.get(RECEPTIONS_PATH)
    def list_receptions(publication_id: str, version: int, response: Response,
                        principal: Principal = Depends(current_principal)) -> dict:
        app.state.receiver.parse({"publication_id": publication_id, "version": version})
        response.headers["Cache-Control"] = "no-store"
        return {"items": app.state.receiver.store.recent(publication_id, version)}

    @app.post(RECEPTION_RETRY_PATH, status_code=202)
    def resume_reception(import_id: str, response: Response,
                         principal: Principal = Depends(current_principal)) -> dict:
        row = app.state.receiver.get(import_id)
        if row["state"] != "imported":
            ensure_self_active("reprendre une réception")
        response.headers["Cache-Control"] = "no-store"
        return app.state.receiver.resume(principal, import_id)

    @app.post(WITHDRAW_PATH, status_code=202)
    def withdraw_publication(publication_id: str, version: str, response: Response, payload: object = Body(default=None),
                             idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                             principal: Principal = Depends(current_principal)) -> dict:
        """US-039 : retrait motivé. Auteur et statut relus dans le registre ; la réponse n'annonce un retrait
        confirmé qu'après le reçu confirmé de la transaction."""
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")
        if not idempotency_key or not UUID4.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "En-tête Idempotency-Key absent ou invalide (UUID v4).")
        publication_id, number, reason = parse_withdrawal(publication_id, version, payload)
        latest = app.state.withdrawer.store.latest(publication_id)
        if latest is None or latest["operation_id"] != idempotency_key:
            ensure_self_active("retirer une publication")
        view, started = app.state.withdrawer.request(publication_id, number, reason, idempotency_key,
                                                     principal.username or principal.user_id)
        response.headers["Idempotency-Replayed"] = str(not started).lower()
        response.headers["Location"] = WITHDRAWAL_PATH.format(publication_id=publication_id)
        response.headers["Cache-Control"] = "no-store"
        return view

    @app.get(WITHDRAWAL_PATH)
    def get_withdrawal(publication_id: str, response: Response, principal: Principal = Depends(current_principal)) -> dict:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED", "Action limitée à votre organisation.")
        if not PUBLICATION_ID.fullmatch(publication_id):
            raise ProblemError("VALIDATION_FAILED", "publication_id attendu (0x + 64 hexadécimaux minuscules).")
        response.headers["Cache-Control"] = "no-store"
        return app.state.withdrawer.current(publication_id)

    @app.get(RECIPIENTS_PATH)
    def get_publication_recipients(publication_id: str, version: str, response: Response,
                                   principal: Principal = Depends(current_principal)) -> dict:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED")
        pub, number = recipient_reference(publication_id, version)
        response.headers["Cache-Control"] = "no-store"
        return app.state.recipient_access.current(pub, number)

    @app.put(RECIPIENTS_PATH, status_code=202)
    def update_publication_recipients(publication_id: str, version: str, response: Response,
                                      payload: object = Body(default=None),
                                      idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                                      principal: Principal = Depends(current_principal)) -> dict:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED")
        if not idempotency_key or not UUID4.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key attendu (UUID v4).")
        pub, number = recipient_reference(publication_id, version)
        recipients = parse_recipients(payload, settings.org_id)
        if app.state.recipient_access.store.get(idempotency_key) is None:
            ensure_self_active("modifier les destinataires")
        task, started = app.state.recipient_access.request(pub, number, recipients, idempotency_key)
        response.headers["Idempotency-Replayed"] = str(not started).lower()
        response.headers["Location"] = RECIPIENTS_PATH.format(publication_id=pub, version=number)
        response.headers["Cache-Control"] = "no-store"
        return task

    @app.get(CORRECTION_PATH)
    def get_correction_context(publication_id: str, version: str, response: Response,
                                principal: Principal = Depends(current_principal)) -> dict:
        if principal.org_id != settings.org_id:
            raise ProblemError("ACCESS_DENIED")
        pub, number = correction_reference(publication_id, version)
        response.headers["Cache-Control"] = "no-store"
        return app.state.corrections.context(pub, number)

    @app.get(RECEPTION_PATH)
    def get_reception(import_id: str, principal: Principal = Depends(current_principal)) -> dict:
        return reception_view(app.state.receiver.get(import_id))

    @app.get(RECEPTION_PREVIEW_PATH)
    def get_reception_preview(import_id: str, response: Response,
                              principal: Principal = Depends(current_principal)) -> dict:
        response.headers["Cache-Control"] = "no-store"
        return app.state.receiver.preview(import_id)

    @app.post(RECEPTION_IMPORT_PATH)
    def confirm_import(import_id: str, response: Response, principal: Principal = Depends(current_principal),
                       idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                       acceptance: object = Body(default=None)) -> dict:
        view, replayed = app.state.receiver.confirm_import(principal, import_id, idempotency_key, acceptance)
        response.headers["Idempotency-Replayed"] = "true" if replayed else "false"
        response.headers["Cache-Control"] = "no-store"
        if schemas.errors("import.schema.json", view):
            raise ProblemError("INTERNAL", "Tâche d'import non conforme au contrat.")
        return view

    @app.get(RECEPTION_COMPARISON_PATH)
    def compare_received_version(import_id: str, response: Response,
                                 principal: Principal = Depends(current_principal)) -> dict:
        response.headers["Cache-Control"] = "no-store"
        return app.state.receiver.comparison(import_id)

    # ------------------------------------------------------------ évaluations protégées (US-044)
    @app.get(ASSESSMENT_VIEW_PATH)
    def list_version_assessments(publication_id: str, version: str, response: Response,
                                 principal: Principal = Depends(current_principal)):
        own_org(principal)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessment_view.listing(publication_id, version)

    @app.get(ASSESSMENT_VIEW_PATH + "/{assessor_org_id}/justification")
    def open_partner_justification(publication_id: str, version: str, assessor_org_id: str, response: Response,
                                   principal: Principal = Depends(current_principal)):
        own_org(principal)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessment_view.open(publication_id, version, assessor_org_id)

    @app.get(assessment_api.BASE)
    def get_own_assessment(publication_id: str, version: str, response: Response,
                           principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessments.for_version(publication_id, version)

    @app.post(assessment_api.BASE, status_code=202)
    def submit_assessment(response: Response, payload: object = Body(default=None),
                          idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                          principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        task, started = app.state.assessments.request(idempotency_key, payload, principal.user_id)
        response.headers.update({"Cache-Control": "no-store", "Idempotency-Replayed": str(not started).lower(),
                                 "Location": assessment_api.BASE + "/" + task["operation_id"]})
        if not started:
            response.status_code = 200
        return task

    @app.get(assessment_api.BASE + "/{operation_id}")
    def get_assessment(operation_id: str, response: Response,
                       principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessments.get(operation_id)

    @app.get(assessment_api.BASE + "/{operation_id}/justification")
    def assessment_justification(operation_id: str, response: Response,
                                 principal: Principal = Depends(current_principal)) -> dict:
        own_org(principal)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessments.justification(operation_id)

    @app.get(assessment_api.EXCHANGE + "/package")
    def exchange_assessment_package(publication_id: str, version: str, request: Request):
        caller = current_exchange_caller(request)
        stored = app.state.assessments.package(publication_id, version, caller.org_id)
        return StreamingResponse(exchange_api.chunks(stored.blob), media_type="application/octet-stream",
            headers={"Digest-SHA256": stored.sha256, "Content-Length": str(stored.size),
                     "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.get(assessment_api.EXCHANGE + "/key-envelope")
    def exchange_assessment_envelope(publication_id: str, version: str, request: Request, response: Response):
        caller = current_exchange_caller(request)
        response.headers["Cache-Control"] = "no-store"
        return app.state.assessments.envelope(publication_id, version, caller.org_id)

    # ------------------------------------------------------------ échange producteur (US-029)
    @app.get(exchange_api.PACKAGE_PATH)
    def exchange_package(publication_id: str, version: str, request: Request):
        caller = current_exchange_caller(request)
        try:
            allowed, blob = app.state.exchange.package(caller.org_id, publication_id, version)
        except ProblemError as exc:
            exchange_api.audit("package", caller.org_id, publication_id, version, exc.code)
            raise
        exchange_api.audit("package", caller.org_id, publication_id, version, "transmis")
        headers = {"Digest-SHA256": allowed.ciphertext_hash, "Content-Length": str(len(blob)),
                   "CTI-Share-Publication": allowed.publication_id, "CTI-Share-Version": str(allowed.version),
                   "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if allowed.tx_hash:
            headers["CTI-Share-Proof-Tx"] = allowed.tx_hash
        return StreamingResponse(exchange_api.chunks(blob), media_type="application/octet-stream", headers=headers)

    @app.get(exchange_api.ENVELOPE_PATH)
    def exchange_envelope(publication_id: str, version: str, request: Request, response: Response) -> dict:
        caller = current_exchange_caller(request)
        try:
            entry = app.state.exchange.envelope(caller.org_id, publication_id, version)
        except ProblemError as exc:
            exchange_api.audit("key-envelope", caller.org_id, publication_id, version, exc.code)
            raise
        exchange_api.audit("key-envelope", caller.org_id, publication_id, version, "transmis")
        response.headers["Cache-Control"] = "no-store"
        return entry

    telemetry = install_observability(app, data_dir=settings.data_dir, service="sharing", organization=settings.org_slug)
    app.state.publisher.telemetry = app.state.receiver.telemetry = telemetry
    def operations_probe():
        registry = "down"
        try:
            registry = "up" if app.state.chain.status(settings.org_id) in {"active", "suspended"} else "down"
        except Exception:
            pass
        cti = "unconfigured" if app.state.cti is None else "down"
        if app.state.cti is not None:
            try:
                cti = "up" if app.state.cti.health() else "down"
            except Exception:
                pass
        return {"registry": registry, "cti_process": cti}, {
            "publications": state_counts(drafts.path, "drafts"),
            "receptions": state_counts(app.state.receiver.store.path, "receptions")}, None
    register_operator(app, telemetry, prefix="/api/v1/sharing", probe=operations_probe)
    return app


class _Late:
    """Lit `app.state.<name>` à chaque appel : les tests et la configuration peuvent le remplacer."""

    def __init__(self, app: FastAPI, name: str) -> None:
        self._app, self._name = app, name

    def __getattr__(self, attr: str):
        return getattr(getattr(self._app.state, self._name), attr)


app = create_app()
