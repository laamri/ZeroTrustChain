"""Publication d'un brouillon jusqu'à la confirmation de sa preuve (SCRUM-35 / US-026).

Relie les briques existantes sans les réécrire :

    brouillon figé (US-021) ─▶ paquet CTI1 (US-022) ─▶ enveloppes (US-023) ─▶ stockage privé (US-024)
        ─▶ transaction `publish` du service blockchain (US-013) ─▶ reçu confirmé ─▶ paquet confirmé

États de la tâche (draft.schema.json, PublicationTaskState) :

    draft ─▶ prepared ─▶ submitted ─▶ confirmed ─▶ available
                                                └─▶ unavailable  (preuve confirmée, paquet absent)
    toute étape ─▶ failed  (failure.at_state = étape atteinte ; raison assainie)

Règles :
- une seule publication logique par brouillon : une seconde validation renvoie la même tâche ;
- `available` uniquement après le reçu confirmé du registre **et** la présence du paquet, à l'empreinte
  enregistrée ; jamais d'état de succès après un échec de chiffrement, de stockage ou un revert ;
- tant que rien n'est confirmé, le paquet stocké est supprimé en cas d'échec définitif (refus, revert) ;
  il ne l'est jamais si l'issue de la transaction est inconnue ;
- les raisons d'échec ne contiennent ni IOC, ni clé, ni chemin, ni détail réseau.

La reprise automatique après un arrêt du service est hors périmètre ; une tâche `submitted` avance
néanmoins à chaque lecture du brouillon (`refresh`).
"""
from __future__ import annotations

import hmac
import logging
import os
import socket
import threading
import time
import uuid
from typing import Callable

import httpx
from ztc_auth import ProblemError
from ztc_auth.observability import trace_headers, trace_task

from app import envelopes, packets
from app.directory import DirectoryUnavailable, RecipientRejected
from app.drafts import DraftStore, StateConflict
from app.storage import PacketStore, StorageError

PLAINTEXT_PROFILE = "cti-share/plaintext/v1"
TX_PATH = "/internal/chain/transactions"
TASK_STATES = ("pending", "submitted", "confirmed", "reverted", "failed")
log = logging.getLogger("ztc.sharing.publications")


# ------------------------------------------------------------------ client du service blockchain
class LedgerUnavailable(Exception):
    """Issue inconnue (réseau, délai, réponse illisible) : rien ne peut être conclu."""


class LedgerRejected(Exception):
    """Refus explicite avant tout envoi (4xx) : la transaction n'existe pas."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _task(data: object) -> dict:
    if not isinstance(data, dict) or data.get("state") not in TASK_STATES:
        raise LedgerUnavailable("réponse illisible")
    return {k: data[k] for k in ("operation_id", "state", "tx_hash", "block_number", "confirmed_at", "revert_reason")
            if k in data}


class HttpLedger:
    """Service blockchain de la même organisation, appelé avec le jeton d'appelant `service:sharing`."""

    def __init__(self, base_url: str, issuer, *, timeout: float = 5.0, transport=None):
        self.base_url, self.issuer = base_url.rstrip("/"), issuer
        self.client = httpx.Client(timeout=httpx.Timeout(timeout, connect=2.0), transport=transport,
                                   follow_redirects=False, trust_env=False)

    def _headers(self, **extra) -> dict:
        return {"Authorization": f"Bearer {self.issuer.issue('blockchain')}", "Accept": "application/json", **trace_headers(), **extra}

    def submit(self, operation_id: str, body: dict) -> dict:
        try:
            response = self.client.post(self.base_url + TX_PATH, json=body,
                                        headers=self._headers(**{"Idempotency-Key": operation_id}))
        except httpx.HTTPError:
            raise LedgerUnavailable("service blockchain injoignable") from None
        return self._parse(response)

    def get(self, operation_id: str) -> dict | None:
        """Tâche du service blockchain, ou None s'il ne l'a jamais reçue."""
        try:
            response = self.client.get(f"{self.base_url}{TX_PATH}/{operation_id}", headers=self._headers())
        except httpx.HTTPError:
            raise LedgerUnavailable("service blockchain injoignable") from None
        if response.status_code == 404:
            return None
        return self._parse(response)

    @staticmethod
    def _parse(response: httpx.Response) -> dict:
        if response.status_code in (200, 202):
            try:
                return _task(response.json())
            except ValueError:
                raise LedgerUnavailable("réponse illisible") from None
        if 400 <= response.status_code < 500 and response.status_code not in (408, 429):
            try:
                code = response.json().get("code", "INTERNAL")
            except (ValueError, AttributeError):
                code = "INTERNAL"
            raise LedgerRejected(str(code)[:40])
        raise LedgerUnavailable(f"HTTP {response.status_code}")


class UnconfiguredLedger:
    def submit(self, operation_id: str, body: dict) -> dict:
        raise LedgerRejected("CHAIN_UNREACHABLE")

    def get(self, operation_id: str) -> dict | None:
        raise LedgerUnavailable("service blockchain non configuré")


# ------------------------------------------------------------------ flux de publication
class PublicationFailed(Exception):
    def __init__(self, code: str, message: str, *, retryable: bool = False, discard: bool = True):
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.retryable, self.discard = code, message[:500], retryable, discard


class Publisher:
    def __init__(self, drafts: DraftStore, store: PacketStore, directory, ledger, *, org_id: str,
                 poll_interval: float = 2.0, poll_timeout: float = 300.0,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time, max_attempts: int = 5, backoff_s: float = 15.0,
                 owner: str | None = None):
        self.drafts, self.store, self.directory, self.ledger = drafts, store, directory, ledger
        self.org_id = org_id
        self.poll_interval, self.poll_timeout, self.sleep, self.clock = poll_interval, poll_timeout, sleep, clock
        # US-037 : bail en base (plusieurs processus), reprises automatiques bornées avec attente exponentielle.
        self.wall, self.max_attempts, self.backoff_s = wall, max_attempts, backoff_s
        self.owner = owner or f"{socket.gethostname()[:40]}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self._running: set[str] = set()
        self._guard = threading.Lock()
        self.background = True  # les tests exécutent le flux dans le thread de la requête
        self.correction_guard = None  # US-038 : contrôle de la base confirmée avant une nouvelle soumission

    @property
    def lease_ttl(self) -> float:
        return self.poll_timeout + 60.0

    def _take(self, draft_id: str) -> bool:
        """Réserve la tâche dans ce processus puis en base ; False si un autre worker la traite."""
        with self._guard:
            if draft_id in self._running:
                return False
            self._running.add(draft_id)
        if self.drafts.acquire(draft_id, self.owner, self.lease_ttl, self.wall()):
            return True
        with self._guard:
            self._running.discard(draft_id)
        log.info("tache de publication %s deja traitee par un autre worker", draft_id[:8])
        return False

    def _drop(self, draft_id: str) -> None:
        self.drafts.release(draft_id, self.owner)
        with self._guard:
            self._running.discard(draft_id)

    # -------------------------------------------------------------- points d'entrée
    def start(self, draft_id: str, *, background: bool | None = None) -> None:
        """Lance le flux une seule fois par brouillon (les validations suivantes le trouvent en cours)."""
        if telemetry := getattr(self, "telemetry", None):
            telemetry.bind("draft", draft_id)  # Before spawning a thread: persist the incoming request's trace.
        background = self.background if background is None else background
        if not self._take(draft_id):
            return
        if background:
            threading.Thread(target=self._run_guarded, args=(draft_id,), name=f"publish-{draft_id[:8]}",
                             daemon=True).start()
        else:
            self._run_guarded(draft_id)

    @trace_task("draft")
    def refresh(self, draft_id: str) -> None:
        """Une lecture du brouillon fait avancer une tâche `submitted` laissée sans suivi."""
        document = self.drafts.get(draft_id)
        if document is None or document["state"] not in ("submitted", "confirmed"):
            return
        if not self._take(draft_id):
            return
        try:
            self._follow(draft_id, document, once=True)
        except PublicationFailed as exc:
            self._fail(draft_id, exc)
        except Exception as exc:  # noqa: BLE001 - lecture : l'état enregistré reste la référence
            log.warning("suivi de publication interrompu : %s", type(exc).__name__)
        finally:
            self._drop(draft_id)

    @trace_task("draft")
    def _run_guarded(self, draft_id: str) -> None:
        try:
            self.run(draft_id)
        except Exception as exc:  # noqa: BLE001 - jamais de détail brut dans les journaux ni l'état
            log.warning("publication interrompue : %s", type(exc).__name__)
            self._fail(draft_id, PublicationFailed("INTERNAL", "Erreur interne : publication interrompue.",
                                                   discard=False))
        finally:
            self._drop(draft_id)

    # -------------------------------------------------------------- étapes
    def run(self, draft_id: str) -> None:
        document = self.drafts.get(draft_id)
        if document is None:
            return
        try:
            if document["state"] == "draft":
                document = self._prepare(draft_id)
            if document["state"] == "prepared":
                document = self._submit(draft_id, document)
            if document["state"] in ("submitted", "confirmed"):
                self._follow(draft_id, document, once=False)
        except PublicationFailed as exc:
            self._fail(draft_id, exc)

    def _prepare(self, draft_id: str) -> dict:
        found = self.drafts.preview(draft_id)
        draft, snapshot, frozen = found["draft"], found["snapshot"], found["recipients"]
        publication_id, version = draft["publication_id"], draft["version"]
        recipient_keys = {r: self._verified(r, expected=_frozen(frozen, r)) for r in draft["recipients"]}
        producer_key = self._verified(self.org_id, expected=None)
        try:
            context = packets.PacketContext(publication_id, version, self.org_id)
            sealed = packets.prepare({"schema": PLAINTEXT_PROFILE, "publication_id": publication_id,
                                      "version": version, "producer_org_id": self.org_id, "content": snapshot},
                                     context)
            wrapped = envelopes.wrap_for_draft(sealed.key, context, draft_recipients=draft["recipients"],
                                               recipient_keys=recipient_keys, producer_key=producer_key)
        except packets.PacketError as exc:
            raise PublicationFailed(exc.code, f"Chiffrement impossible : {exc.message}.") from None
        try:
            envelopes.store_sealed(self.store, sealed, wrapped)
        except packets.PacketError as exc:  # EnvelopeError
            raise PublicationFailed(exc.code, f"Stockage refusé : {exc.message}.") from None
        except StorageError as exc:
            raise PublicationFailed(exc.code, f"Stockage du paquet impossible : {exc.message}.",
                                    retryable=exc.code == "INTERNAL") from None
        return self.drafts.advance(draft_id, "prepared", expect=("draft",),
                                   ciphertext_sha256=sealed.ciphertext_sha256)

    def _verified(self, org_id: str, *, expected: str | None):
        own = org_id == self.org_id
        try:
            key = self.directory.verify(org_id)
        except RecipientRejected as exc:
            what = "la clé de votre organisation n'est pas publiée dans l'annuaire" if own \
                else f"destinataire {org_id[:10]}… sans clé vérifiée ({exc})"
            raise PublicationFailed("VALIDATION_FAILED", what[:300]) from None
        except DirectoryUnavailable:
            raise PublicationFailed("CHAIN_UNREACHABLE", "Annuaire des clés injoignable : rien n'a été chiffré.",
                                    retryable=True) from None
        if expected is not None and not hmac.compare_digest(key.fingerprint_sha256, expected):
            raise PublicationFailed("CONFLICT", f"La clé du destinataire {org_id[:10]}… a changé depuis le brouillon : "
                                                "préparez un nouveau brouillon.")
        return key

    def _submit(self, draft_id: str, document: dict) -> dict:
        if telemetry := getattr(self, "telemetry", None):
            telemetry.emit("publication_prepared", kind="publication", reference=document["publication_id"], state=document["state"])
        operation_id = self.drafts.ledger_operation(draft_id)
        is_new_operation = operation_id is None
        if operation_id is None:
            # Enregistré avant l'envoi : toute relecture suit la même transaction, jamais une seconde.
            operation_id = str(uuid.uuid4())
            document = self.drafts.advance(draft_id, "prepared", expect=("prepared",), ledger_operation_id=operation_id)
        if telemetry := getattr(self, "telemetry", None):
            telemetry.emit("ledger_operation", kind="operation", reference=operation_id)
        if not is_new_operation:
            # US-037 : reprise après un arrêt — relire la transaction connue avant tout nouvel envoi.
            try:
                known = self.ledger.get(operation_id)
            except LedgerUnavailable:
                raise PublicationFailed("CHAIN_UNREACHABLE", "Service blockchain injoignable : issue de la "
                                        "transaction inconnue, paquet conservé.", retryable=True, discard=False) from None
            if known is not None:
                return self._apply(draft_id, document, known)
        if document.get("previous") is not None and self.correction_guard is not None:
            try:
                self.correction_guard(document)
            except ProblemError as exc:
                raise PublicationFailed(exc.code, "Correction non envoyée : " + (exc.detail or "droits du registre illisibles."),
                                        retryable=exc.code == "CHAIN_UNREACHABLE") from None
        version = document["version"]
        body = {"action": "publish", "publication_id": document["publication_id"], "version": version,
                "previous_version": None if version == 1 else version - 1,
                "ciphertext_hash": document["ciphertext_sha256"], "recipients": list(document["recipients"])}
        try:
            task = self.ledger.submit(operation_id, body)
        except LedgerRejected as exc:
            raise PublicationFailed(exc.code if exc.code in _KNOWN else "TX_FAILED",
                                    f"Transaction refusée par le service blockchain ({exc.code}) : rien n'a été envoyé.",
                                    retryable=exc.code == "CHAIN_UNREACHABLE") from None
        except LedgerUnavailable:
            # Issue inconnue : la tâche a peut-être été reçue. On relit avant de conclure.
            try:
                task = self.ledger.get(operation_id)
            except LedgerUnavailable:
                raise PublicationFailed("CHAIN_UNREACHABLE", "Service blockchain injoignable : issue de la "
                                        "transaction inconnue, paquet conservé.", retryable=True, discard=False) from None
            if task is None:
                raise PublicationFailed("CHAIN_UNREACHABLE", "Service blockchain injoignable : rien n'a été envoyé.",
                                        retryable=True) from None
        return self._apply(draft_id, document, task)

    def _follow(self, draft_id: str, document: dict, *, once: bool) -> None:
        operation_id = self.drafts.ledger_operation(draft_id)
        if operation_id is None:
            raise PublicationFailed("INTERNAL", "Transaction introuvable pour ce brouillon.", discard=False)
        deadline = self.clock() + self.poll_timeout
        while document["state"] == "submitted":
            try:
                task = self.ledger.get(operation_id)
            except LedgerUnavailable:
                task = {"state": "submitted"}  # issue inconnue : on réessaie, sans rien conclure
            if task is None:
                raise PublicationFailed("TX_FAILED", "Transaction inconnue du service blockchain.", discard=False)
            document = self._apply(draft_id, document, task)
            if document["state"] != "submitted" or once or self.clock() >= deadline:
                break
            self.sleep(self.poll_interval)
        if document["state"] == "confirmed":
            self._make_available(draft_id, document)

    def _apply(self, draft_id: str, document: dict, task: dict) -> dict:
        state = task.get("state")
        if state == "failed" and task.get("tx_hash") and task.get("block_number") is None:
            state = "submitted"  # envoi incertain : le service blockchain vérifie encore la chaîne
        if state in ("reverted", "failed"):
            reason = str(task.get("revert_reason") or "transaction rejetée par le registre")[:200]
            raise PublicationFailed("TX_FAILED", f"Transaction non confirmée : {reason}.",
                                    discard=state == "reverted" or not task.get("tx_hash"))
        tx_hash = task.get("tx_hash")
        if not tx_hash:
            return document  # en attente d'envoi par le service blockchain
        if state == "confirmed":
            if not isinstance(task.get("block_number"), int) or not task.get("confirmed_at"):
                return document
            tx = {"tx_hash": tx_hash, "block_number": task["block_number"], "confirmed_at": task["confirmed_at"]}
            if document["state"] == "prepared":
                document = self.drafts.advance(draft_id, "submitted", expect=("prepared",), tx={"tx_hash": tx_hash})
            return self.drafts.advance(draft_id, "confirmed", expect=("submitted",), tx=tx)
        if document["state"] == "prepared":
            return self.drafts.advance(draft_id, "submitted", expect=("prepared",), tx={"tx_hash": tx_hash})
        return document

    def _make_available(self, draft_id: str, document: dict, *, expect: tuple[str, ...] = ("confirmed",)) -> None:
        """Disponible seulement si le paquet est présent, intact, et marqué confirmé dans le stockage."""
        try:
            stored = self.store.confirm(document["publication_id"], document["version"])
            present = hmac.compare_digest(stored.sha256, document["ciphertext_sha256"]) \
                and hmac.compare_digest(packets.fingerprint(stored.blob), document["ciphertext_sha256"])
        except StorageError:
            present = False
        if present:
            self.drafts.advance(draft_id, "available", expect=expect)
        elif "unavailable" not in expect:
            self.drafts.advance(draft_id, "unavailable", expect=expect)

    def _fail(self, draft_id: str, exc: PublicationFailed) -> None:
        document = self.drafts.get(draft_id)
        if document is None or document["state"] in ("confirmed", "available", "unavailable", "failed"):
            return  # jamais d'échec affiché par-dessus une preuve confirmée
        if exc.discard and document["state"] in ("draft", "prepared", "submitted"):
            try:
                self.store.delete(document["publication_id"], document["version"])
            except (StorageError, OSError):
                pass  # rien de stocké, ou déjà retiré
        retryable, message = exc.retryable, exc.message
        attempts = self.drafts.schedule_retry(draft_id, None)
        if retryable and attempts >= self.max_attempts:
            # US-037 : reprise bornée — au-delà, échec explicite qui attend une relance humaine.
            retryable, message = False, (message + f" Abandon après {attempts} reprises automatiques.")[:500]
        try:
            self.drafts.advance(draft_id, "failed", expect=(document["state"],),
                                failure={"code": exc.code, "message": message, "retryable": retryable,
                                         "at_state": document["state"]})
        except StateConflict:
            return  # la tâche a avancé entre-temps : son nouvel état fait foi
        if exc.discard:
            # Rien d'envoyé (ou transaction rejetée) et paquet retiré : l'opération est close, une reprise
            # repartira d'une nouvelle opération avec un nouveau paquet — jamais de l'ancienne.
            self.drafts.clear_ledger_operation(draft_id)
        if retryable:
            self.drafts.schedule_retry(draft_id, self.wall() + self.backoff_s * (2 ** attempts))

    # -------------------------------------------------------------- reprise (US-037)
    @trace_task("draft")
    def resume(self, draft_id: str, *, manual: bool) -> dict | None:
        """Reprend une tâche en échec, ou revérifie le paquet d'une preuve confirmée indisponible.

        - `unavailable` : seul le stockage est relu ; la preuve n'est jamais resoumise ni réécrite.
        - `failed` : automatique seulement si l'erreur est transitoire ; manuelle (relance habilitée) sinon.
          Transaction rejetée : nouvelle opération et nouveau paquet. Issue inconnue : même opération, relue
          d'abord. Paquet conservé : on repart de l'étape atteinte ; sinon de la préparation.
        """
        if not self._take(draft_id):
            return self.drafts.get(draft_id)
        try:
            document = self.drafts.get(draft_id)
            if document is None:
                return None
            if document["state"] == "unavailable":
                self._make_available(draft_id, document, expect=("unavailable",))
                return self.drafts.get(draft_id)
            if document["state"] != "failed":
                return document
            failure = document.get("failure") or {}
            if not manual and not failure.get("retryable"):
                self.drafts.schedule_retry(draft_id, None)
                return document
            if manual:
                self.drafts.schedule_retry(draft_id, None, reset=True)
            else:
                self.drafts.count_attempt(draft_id)
            restart = self._restart_state(draft_id, document, failure)
            try:
                self.drafts.advance(draft_id, restart, expect=("failed",))
            except StateConflict:
                return self.drafts.get(draft_id)
            log.info("reprise de publication %s depuis %s (%s)", draft_id[:8], restart,
                     "manuelle" if manual else "automatique")
            self.run(draft_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("reprise de publication interrompue : %s", type(exc).__name__)
            self._fail(draft_id, PublicationFailed("INTERNAL", "Erreur interne : reprise interrompue.", discard=False))
        finally:
            self._drop(draft_id)
        return self.drafts.get(draft_id)

    def _restart_state(self, draft_id: str, document: dict, failure: dict) -> str:
        if failure.get("code") == "TX_FAILED" and self.drafts.ledger_operation(draft_id) is None:
            return "draft"  # transaction rejetée : paquet déjà retiré, nouvelle opération
        at_state = failure.get("at_state")
        if at_state in ("prepared", "submitted") and document.get("ciphertext_sha256") and self._stored(document):
            return at_state
        self._discard(document)  # rien d'envoyé avec ce paquet : il sera préparé à nouveau
        return "draft"

    def _stored(self, document: dict) -> bool:
        try:
            stored = self.store.get(document["publication_id"], document["version"])
        except StorageError:
            return False
        return hmac.compare_digest(stored.sha256, document["ciphertext_sha256"])

    def _discard(self, document: dict) -> None:
        try:
            self.store.delete(document["publication_id"], document["version"])
        except (StorageError, OSError):
            pass


class RecoveryWorker:
    """US-037 : reprend périodiquement les tâches de publication interrompues (redémarrage, panne).

    Chaque tâche est prise sous bail exclusif (DraftStore.acquire) : deux workers, dans un ou plusieurs
    processus, ne la traitent jamais en même temps. Les échecs transitoires sont repris avec une attente
    exponentielle, au plus `Publisher.max_attempts` fois ; les échecs définitifs ne le sont jamais.
    """

    def __init__(self, publisher: Publisher, *, interval_s: float = 30.0, batch: int = 20):
        self.publisher, self.interval_s, self.batch = publisher, interval_s, batch
        self._stop = threading.Event()

    def tick(self) -> list[str]:
        handled = []
        for draft_id, state, _attempts in self.publisher.drafts.pending_recovery(self.publisher.wall(), self.batch):
            if state == "failed":
                self.publisher.resume(draft_id, manual=False)
            else:
                self.publisher.start(draft_id, background=False)
            handled.append(draft_id)
        return handled

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - le worker survit ; l'état en base fait foi
                log.warning("reprise des publications : %s", type(exc).__name__)
            self._stop.wait(self.interval_s)

    def start_thread(self) -> None:
        threading.Thread(target=self.run_forever, name="publication-recovery", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()


_KNOWN = frozenset({"VALIDATION_FAILED", "CONFLICT", "IDEMPOTENCY_CONFLICT", "ROLE_FORBIDDEN", "ACCESS_DENIED",
                    "CHAIN_UNREACHABLE", "TX_FAILED"})


def _frozen(recipients: list[dict], org_id: str) -> str:
    for entry in recipients:
        if entry.get("org_id") == org_id:
            return entry["fingerprint_sha256"]
    raise PublicationFailed("INTERNAL", "Brouillon incohérent : destinataire sans clé retenue.", discard=False)
