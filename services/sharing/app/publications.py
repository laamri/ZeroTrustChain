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
import threading
import time
import uuid
from typing import Callable

import httpx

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
        return {"Authorization": f"Bearer {self.issuer.issue('blockchain')}", "Accept": "application/json", **extra}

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
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.drafts, self.store, self.directory, self.ledger = drafts, store, directory, ledger
        self.org_id = org_id
        self.poll_interval, self.poll_timeout, self.sleep, self.clock = poll_interval, poll_timeout, sleep, clock
        self._running: set[str] = set()
        self._guard = threading.Lock()
        self.background = True  # les tests exécutent le flux dans le thread de la requête

    # -------------------------------------------------------------- points d'entrée
    def start(self, draft_id: str, *, background: bool | None = None) -> None:
        """Lance le flux une seule fois par brouillon (les validations suivantes le trouvent en cours)."""
        background = self.background if background is None else background
        with self._guard:
            if draft_id in self._running:
                return
            self._running.add(draft_id)
        if background:
            threading.Thread(target=self._run_guarded, args=(draft_id,), name=f"publish-{draft_id[:8]}",
                             daemon=True).start()
        else:
            self._run_guarded(draft_id)

    def refresh(self, draft_id: str) -> None:
        """Une lecture du brouillon fait avancer une tâche `submitted` laissée sans suivi."""
        document = self.drafts.get(draft_id)
        if document is None or document["state"] not in ("submitted", "confirmed"):
            return
        with self._guard:
            if draft_id in self._running:
                return
            self._running.add(draft_id)
        try:
            self._follow(draft_id, document, once=True)
        except PublicationFailed as exc:
            self._fail(draft_id, exc)
        except Exception as exc:  # noqa: BLE001 - lecture : l'état enregistré reste la référence
            log.warning("suivi de publication interrompu : %s", type(exc).__name__)
        finally:
            with self._guard:
                self._running.discard(draft_id)

    def _run_guarded(self, draft_id: str) -> None:
        try:
            self.run(draft_id)
        except Exception as exc:  # noqa: BLE001 - jamais de détail brut dans les journaux ni l'état
            log.warning("publication interrompue : %s", type(exc).__name__)
            self._fail(draft_id, PublicationFailed("INTERNAL", "Erreur interne : publication interrompue.",
                                                   discard=False))
        finally:
            with self._guard:
                self._running.discard(draft_id)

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
        operation_id = self.drafts.ledger_operation(draft_id)
        if operation_id is None:
            # Enregistré avant l'envoi : toute relecture suit la même transaction, jamais une seconde.
            operation_id = str(uuid.uuid4())
            document = self.drafts.advance(draft_id, "prepared", expect=("prepared",), ledger_operation_id=operation_id)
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

    def _make_available(self, draft_id: str, document: dict) -> None:
        """Disponible seulement si le paquet est présent, intact, et marqué confirmé dans le stockage."""
        try:
            stored = self.store.confirm(document["publication_id"], document["version"])
            present = hmac.compare_digest(stored.sha256, document["ciphertext_sha256"]) \
                and hmac.compare_digest(packets.fingerprint(stored.blob), document["ciphertext_sha256"])
        except StorageError:
            present = False
        if present:
            self.drafts.advance(draft_id, "available", expect=("confirmed",))
        else:
            self.drafts.advance(draft_id, "unavailable", expect=("confirmed",))

    def _fail(self, draft_id: str, exc: PublicationFailed) -> None:
        document = self.drafts.get(draft_id)
        if document is None or document["state"] in ("confirmed", "available", "unavailable", "failed"):
            return  # jamais d'échec affiché par-dessus une preuve confirmée
        if exc.discard and document["state"] in ("draft", "prepared", "submitted"):
            try:
                self.store.delete(document["publication_id"], document["version"])
            except (StorageError, OSError):
                pass  # rien de stocké, ou déjà retiré
        try:
            self.drafts.advance(draft_id, "failed", expect=(document["state"],),
                                failure={"code": exc.code, "message": exc.message, "retryable": exc.retryable,
                                         "at_state": document["state"]})
        except StateConflict:
            pass  # la tâche a avancé entre-temps : son nouvel état fait foi


_KNOWN = frozenset({"VALIDATION_FAILED", "CONFLICT", "IDEMPOTENCY_CONFLICT", "ROLE_FORBIDDEN", "ACCESS_DENIED",
                    "CHAIN_UNREACHABLE", "TX_FAILED"})


def _frozen(recipients: list[dict], org_id: str) -> str:
    for entry in recipients:
        if entry.get("org_id") == org_id:
            return entry["fingerprint_sha256"]
    raise PublicationFailed("INTERNAL", "Brouillon incohérent : destinataire sans clé retenue.", discard=False)
