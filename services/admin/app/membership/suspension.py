"""Suspension d'une entreprise membre par le coordinateur (SCRUM-45 / US-035).

`PATCH /api/v1/admin/organizations/{org_id}/status` (setOrgStatus, coordinator) avec {status: suspended, reason}.

- Préconditions : organisation admise (admission approuvée) et **active dans OrganizationRegistry** ; une seule
  demande de changement en cours par organisation.
- La commande `suspend_org` est soumise au service blockchain de D (signature par le compte de gouvernance,
  jamais détenu ici). La décision n'est **effective** qu'après confirmation ET relecture du registre (statut
  suspendu) ; jusque-là l'état connu reste « active ».
- Transaction revertée ou échouée : changement `failed`, erreur visible, statut inchangé. Résultat inconnu
  (service injoignable) : `unknown`, relu à la reprise (même Idempotency-Key, sans doublon d'operation_id).
- Audit : chaque étape est journalisée sur la demande d'adhésion de l'organisation (admission, transaction de
  suspension). Rien n'est effacé : publications antérieures et copies déjà reçues restent hors de portée.

La propagation est faite par les lecteurs du registre : l'annuaire écarte une organisation suspendue (US-020),
l'API d'échange refuse ses requêtes (ORG_NOT_ACTIVE, US-028), PublicationRegistry refuse ses publications
(requireActivePublisher) et le service de partage le vérifie avant d'agir.
"""
import json
import re
import uuid

from ztc_auth import ProblemError

from .ledger import LedgerRejected, LedgerUnavailable

ORG_ID = re.compile(r"^0x[0-9a-f]{64}$")
LOCAL_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
FINAL = ("effective", "failed")
TABLE = """CREATE TABLE IF NOT EXISTS org_status_changes (
    operation_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, request_id TEXT NOT NULL, target TEXT NOT NULL,
    reason TEXT NOT NULL, actor TEXT, idempotency_key TEXT NOT NULL UNIQUE, body_sha256 TEXT NOT NULL,
    state TEXT NOT NULL, tx_hash TEXT, block_number INTEGER, last_error TEXT,
    requested_at TEXT NOT NULL, updated_at TEXT NOT NULL, effective_at TEXT)"""
ONE_OPEN = ("CREATE UNIQUE INDEX IF NOT EXISTS one_open_change ON org_status_changes(org_id) "
            "WHERE state NOT IN ('effective', 'failed')")


class OrgStatusService:
    def __init__(self, membership):
        self.membership = membership
        self.store = membership.store
        with self.store.connection(transaction=True) as db:
            db.execute(TABLE)
            db.execute(ONE_OPEN)

    # ------------------------------------------------------------------ lecture
    def _change(self, *, key=None, operation_id=None):
        column, value = ("idempotency_key", key) if key else ("operation_id", operation_id)
        with self.store.connection() as db:
            row = db.execute(f"SELECT * FROM org_status_changes WHERE {column} = ?", (value,)).fetchone()
        return dict(row) if row else None

    def _admission_request(self, org_id):
        with self.store.connection() as db:
            row = db.execute("SELECT a.request_id FROM membership_admissions a JOIN membership_requests r "
                             "USING (request_id) WHERE a.org_id = ? AND r.status = 'approved'", (org_id,)).fetchone()
        return row["request_id"] if row else None

    def _registry_active(self, org_id):
        """True/False selon OrganizationRegistry ; None si l'organisation n'y figure pas."""
        if self.membership.registry is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Registre des organisations non configuré.")
        organization = self.membership.registry.resolve(org_id)  # ProblemError CHAIN_UNREACHABLE si illisible
        return None if organization is None else bool(organization.active)

    @staticmethod
    def view(change, current_status):
        out = {"operation_id": change["operation_id"], "org_id": change["org_id"],
               "requested_status": change["target"], "state": change["state"], "reason": change["reason"],
               "current_status": current_status, "requested_at": change["requested_at"],
               "updated_at": change["updated_at"]}
        if change["tx_hash"]:
            out["tx"] = {"tx_hash": change["tx_hash"], **({"block_number": change["block_number"]}
                                                           if change["block_number"] is not None else {})}
        if change["last_error"]:
            out["error"] = change["last_error"]
        if change["effective_at"]:
            out["effective_at"] = change["effective_at"]
        return out

    def _current(self, change):
        """Statut courant lu dans le registre (source de vérité) ; à défaut, déduit du changement suivi."""
        try:
            active = self._registry_active(change["org_id"])
        except ProblemError:
            active = None
        if active is None:
            return "suspended" if change["state"] == "effective" else "active"
        return "active" if active else "suspended"

    # ------------------------------------------------------------------ commande
    def set_status(self, headers, org_id, idempotency_key, raw_body):
        principal = self.membership.authorize("setOrgStatus", headers)
        if not isinstance(org_id, str) or not ORG_ID.fullmatch(org_id):
            raise ProblemError("NOT_FOUND")
        if not idempotency_key or not LOCAL_ID.fullmatch(idempotency_key):
            raise ProblemError("VALIDATION_FAILED", "Idempotency-Key absente ou invalide (UUID v4).",
                               errors=[{"pointer": "/headers/Idempotency-Key", "message": "UUID v4 attendu."}])
        body = self._parse(raw_body)
        digest = self.membership_digest(org_id, body)
        existing = self._change(key=idempotency_key)
        if existing is not None:
            if existing["org_id"] != org_id or existing["body_sha256"] != digest:
                raise ProblemError("IDEMPOTENCY_CONFLICT", "Clé d'idempotence déjà utilisée avec un autre corps.")
            return self.reconcile(existing["operation_id"])
        request_id = self._admission_request(org_id)
        if request_id is None:
            raise ProblemError("NOT_FOUND", "Aucune entreprise admise avec cet identifiant.")
        if org_id == self.membership_coordinator():
            raise ProblemError("CONFLICT", "Le coordinateur ne peut pas se suspendre lui-même.")
        active = self._registry_active(org_id)
        if active is None:
            raise ProblemError("NOT_FOUND", "Organisation absente du registre.")
        if not active:
            raise ProblemError("CONFLICT", "Organisation déjà suspendue dans le registre.")
        if self.membership.ledger is None:
            raise ProblemError("CHAIN_UNREACHABLE", "Service blockchain du coordinateur non configuré.")
        now, operation_id = self.membership.now(), str(uuid.uuid4())
        try:
            with self.store.connection(transaction=True) as db:
                db.execute("INSERT INTO org_status_changes (operation_id, org_id, request_id, target, reason, actor, "
                           "idempotency_key, body_sha256, state, requested_at, updated_at) "
                           "VALUES (?, ?, ?, 'suspended', ?, ?, ?, ?, 'pending', ?, ?)",
                           (operation_id, org_id, request_id, body["reason"], principal.user_id, idempotency_key,
                            digest, now, now))
                self.store.audit(db, request_id, now, "suspension_requested", principal.user_id,
                                 f"operation={operation_id} motif={body['reason'][:200]}")
        except Exception as error:  # index unique : un changement est déjà en cours pour cette organisation
            if "UNIQUE" in str(error):
                raise ProblemError("CONFLICT", "Un changement de statut est déjà en cours pour cette organisation.") \
                    from None
            raise
        self._submit(operation_id)
        return self.reconcile(operation_id, read_ledger=False)

    @staticmethod
    def _parse(raw_body):
        try:
            body = json.loads(raw_body)
        except ValueError:
            raise ProblemError("VALIDATION_FAILED", "JSON invalide.") from None
        if not isinstance(body, dict) or set(body) != {"status", "reason"}:
            raise ProblemError("VALIDATION_FAILED", "Champs attendus : status, reason.")
        if body["status"] == "active":
            raise ProblemError("VALIDATION_FAILED", "Réactivation non prise en charge (hors périmètre US-035).",
                               errors=[{"pointer": "/status", "message": "suspended attendu"}])
        if body["status"] != "suspended":
            raise ProblemError("VALIDATION_FAILED", errors=[{"pointer": "/status", "message": "suspended attendu"}])
        reason = body["reason"].strip() if isinstance(body["reason"], str) else ""
        if not reason or len(body["reason"]) > 500:
            raise ProblemError("VALIDATION_FAILED", "Motif obligatoire (500 caractères au plus).",
                               errors=[{"pointer": "/reason", "message": "Motif vide ou trop long."}])
        return {"status": "suspended", "reason": reason}

    def membership_digest(self, org_id, body):
        from .service import _sha256, canonical
        return _sha256(org_id + "\n" + canonical(body))

    def membership_coordinator(self):
        return getattr(self.membership, "coordinator_org_id", None)

    # ------------------------------------------------------------------ suivi de la transaction
    def _update(self, operation_id, *, audit=None, **fields):
        now = self.membership.now()
        fields["updated_at"] = now
        with self.store.connection(transaction=True) as db:
            row = db.execute("SELECT * FROM org_status_changes WHERE operation_id = ?", (operation_id,)).fetchone()
            if row is None or row["state"] in FINAL:
                return
            db.execute(f"UPDATE org_status_changes SET {', '.join(f'{k} = ?' for k in fields)} WHERE operation_id = ?",
                       (*fields.values(), operation_id))
            if audit:
                tx = fields.get("tx_hash") or row["tx_hash"]
                self.store.audit(db, row["request_id"], now, audit,
                                 detail=f"operation={operation_id}" + (f" tx={tx}" if tx else "")
                                 + (f" {fields['last_error']}" if fields.get("last_error") else ""))

    def _submit(self, operation_id):
        change = self._change(operation_id=operation_id)
        try:
            task = self.membership.ledger.submit_action(operation_id, {"action": "suspend_org",
                                                                       "org_id": change["org_id"]})
        except LedgerUnavailable:
            self._update(operation_id, state="unknown",
                         last_error="Résultat inconnu : service blockchain injoignable. Nouvelle vérification à la reprise.")
            return
        except LedgerRejected as error:
            self._update(operation_id, state="failed", audit="suspension_failed",
                         last_error=f"Refus du service blockchain avant envoi ({error.code}).")
            return
        self._settle(operation_id, task)

    def _settle(self, operation_id, task):
        state = task.get("state")
        common = {"tx_hash": task.get("tx_hash"), "block_number": task.get("block_number")}
        common = {k: v for k, v in common.items() if v is not None}
        if state in ("pending", "submitted"):
            self._update(operation_id, state="submitted", last_error=None,
                         audit="suspension_submitted" if task.get("tx_hash") else None, **common)
            return
        if state in ("reverted", "failed"):
            reason = (task.get("revert_reason") or "").strip()[:120]
            self._update(operation_id, state="failed", audit="suspension_failed", **common,
                         last_error=f"Transaction {'revertée' if state == 'reverted' else 'échouée'}"
                         + (f" : {reason}" if reason else "") + ". Statut inchangé.")
            return
        # Confirmée : effective seulement si le registre lu indique bien la suspension.
        change = self._change(operation_id=operation_id)
        try:
            active = self._registry_active(change["org_id"])
        except ProblemError:
            self._update(operation_id, state="confirmed", last_error="Registre illisible : vérification à la reprise.",
                         **common)
            return
        if active is False:
            self._update(operation_id, state="effective", last_error=None, effective_at=self.membership.now(),
                         audit="suspension_confirmed", **common)
        else:
            self._update(operation_id, state="confirmed", **common,
                         last_error="Transaction confirmée mais registre non concordant : suspension non effective.")

    def reconcile(self, operation_id, *, read_ledger=True):
        change = self._change(operation_id=operation_id)
        if read_ledger and change["state"] not in FINAL:
            try:
                task = self.membership.ledger.get(operation_id) if self.membership.ledger else None
            except (LedgerUnavailable, LedgerRejected):
                self._update(operation_id, state="unknown", last_error="Résultat inconnu : service blockchain injoignable.")
                task = False
            if task is None:
                self._submit(operation_id)  # jamais reçue : même operation_id, pas de doublon
            elif task:
                self._settle(operation_id, task)
            change = self._change(operation_id=operation_id)
        return self.view(change, self._current(change))
