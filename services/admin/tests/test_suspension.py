"""US-035 : suspension d'une entreprise par le coordinateur, effective seulement après confirmation."""
import json
import tempfile
import unittest
import uuid
from contextlib import closing
import sqlite3

from eth_account import Account

from admission_support import AdmissionLab
from app.membership.ledger import LedgerRejected, LedgerUnavailable
from ztc_auth import ProblemError

STATUS = "/api/v1/admin/organizations/{}/status"
REASON = "Manquement grave à la charte du consortium."


class SuspensionTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="suspension-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = AdmissionLab(self.temporary.name)
        self.client = self.lab.client()
        self.org_id, self.request_id, self.account = self.admitted()

    def admitted(self, n=1, slug="org-e"):
        request_id, _, account = self.lab.ready(self.client, n)
        admission = self.lab.decide(self.client, request_id, self.lab.approval(slug)).json()["admission"]
        self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=7)
        self.lab.register_on_chain(admission["org_id"], account.address)
        assert self.lab.detail(self.client, request_id).json()["status"] == "approved"
        return admission["org_id"], request_id, account

    def suspend(self, org_id=None, body=None, key=None, headers=None):
        headers = {**(headers or self.lab.coordinator()), "Idempotency-Key": key or str(uuid.uuid4())}
        return self.client.patch(STATUS.format(org_id or self.org_id), headers=headers,
                                 json=body if body is not None else {"status": "suspended", "reason": REASON})

    def confirm_on_chain(self, operation_id, *, suspended=True):
        self.lab.ledger.update(operation_id, state="confirmed", block_number=99)
        self.lab.register_on_chain(self.org_id, self.account.address, active=not suspended)

    def audit(self):
        with closing(sqlite3.connect(self.lab.membership.database)) as db:
            return [r[0] for r in db.execute("SELECT action FROM membership_audit WHERE request_id = ? ORDER BY id",
                                             (self.request_id,))]

    # ------------------------------------------------------------------ CA1
    def test_suspension_effective_only_after_confirmation(self):
        key = str(uuid.uuid4())
        started = self.suspend(key=key)
        self.assertEqual(started.status_code, 202, started.text)
        body = started.json()
        self.assertEqual((body["state"], body["current_status"], body["requested_status"]),
                         ("submitted", "active", "suspended"))
        self.assertEqual(self.lab.ledger.actions, [{"operation_id": body["operation_id"], "action": "suspend_org",
                                                    "org_id": self.org_id}])
        # Confirmée mais registre encore actif : pas effective.
        self.lab.ledger.update(body["operation_id"], state="confirmed", block_number=99)
        pending = self.suspend(key=key).json()
        self.assertEqual((pending["state"], pending["current_status"]), ("confirmed", "active"))
        self.assertIn("non concordant", pending["error"])
        self.lab.register_on_chain(self.org_id, self.account.address, active=False)
        done = self.suspend(key=key).json()
        self.assertEqual((done["state"], done["current_status"]), ("effective", "suspended"))
        self.assertEqual(done["tx"]["block_number"], 99)
        self.assertIn("effective_at", done)
        self.assertEqual(len(self.lab.ledger.actions), 1)  # reprise sans nouvelle soumission

    def test_only_the_coordinator_can_suspend(self):
        for role in ("org_admin", "contributor", "reader"):
            self.assertEqual(self.suspend(headers=self.lab.coordinator(role)).status_code, 403, role)
        self.assertEqual(self.client.patch(STATUS.format(self.org_id), json={"status": "suspended", "reason": REASON},
                                           headers={"Idempotency-Key": str(uuid.uuid4())}).status_code, 401)
        self.assertEqual(self.lab.ledger.actions, [])

    def test_only_an_active_admitted_member(self):
        self.assertEqual(self.suspend(org_id="0x" + "77" * 32).status_code, 404)
        self.assertEqual(self.suspend(org_id="pas-un-org").status_code, 404)
        self.lab.register_on_chain(self.org_id, self.account.address, active=False)
        self.assertEqual(self.suspend().status_code, 409)
        self.lab.registry.records.pop(self.org_id)
        self.assertEqual(self.suspend().status_code, 404)
        self.assertEqual(self.lab.ledger.actions, [])

    def test_validation_and_idempotency(self):
        for body in ({"status": "suspended"}, {"status": "suspended", "reason": "  "},
                     {"status": "suspended", "reason": "x" * 501}, {"status": "gelé", "reason": REASON},
                     {"status": "active", "reason": REASON}, {"status": "suspended", "reason": REASON, "x": 1}):
            self.assertEqual(self.suspend(body=body).status_code, 422, body)
        self.assertEqual(self.client.patch(STATUS.format(self.org_id), headers=self.lab.coordinator(),
                                           json={"status": "suspended", "reason": REASON}).status_code, 422)
        key = str(uuid.uuid4())
        self.assertEqual(self.suspend(key=key).status_code, 202)
        conflict = self.suspend(key=key, body={"status": "suspended", "reason": "Autre motif."})
        self.assertEqual(conflict.json()["code"], "IDEMPOTENCY_CONFLICT")
        # Une seule demande en cours par organisation.
        self.assertEqual(self.suspend().status_code, 409)
        self.assertEqual(len(self.lab.ledger.actions), 1)

    # ------------------------------------------------------------------ CA3
    def test_failed_transaction_keeps_a_consistent_visible_state(self):
        key = str(uuid.uuid4())
        operation = self.suspend(key=key).json()["operation_id"]
        self.lab.ledger.update(operation, state="reverted", revert_reason="OrganizationAlreadySuspended")
        failed = self.suspend(key=key).json()
        self.assertEqual((failed["state"], failed["current_status"]), ("failed", "active"))
        self.assertIn("OrganizationAlreadySuspended", failed["error"])
        # Nouvelle tentative possible avec une autre clé.
        retry = self.suspend().json()
        self.assertNotEqual(retry["operation_id"], operation)
        self.confirm_on_chain(retry["operation_id"])
        self.assertEqual(self.suspend(key=key).json()["state"], "failed")  # l'échec reste figé

    def test_unknown_result_then_resume_without_duplicate(self):
        self.lab.ledger.lose_connection()
        key = str(uuid.uuid4())
        lost = self.suspend(key=key).json()
        self.assertEqual((lost["state"], lost["current_status"]), ("unknown", "active"))
        self.assertIn("inconnu", lost["error"])
        self.lab.ledger.failure = None
        resumed = self.suspend(key=key).json()  # jamais reçue : soumise avec le même operation_id
        self.assertEqual(resumed["operation_id"], lost["operation_id"])
        self.assertEqual([a["operation_id"] for a in self.lab.ledger.actions], [lost["operation_id"]])
        self.confirm_on_chain(lost["operation_id"])
        self.assertEqual(self.suspend(key=key).json()["state"], "effective")

    def test_refused_before_sending(self):
        self.lab.ledger.failure = LedgerRejected("ROLE_FORBIDDEN")
        failed = self.suspend().json()
        self.assertEqual(failed["state"], "failed")
        self.assertIn("ROLE_FORBIDDEN", failed["error"])

    def test_unreadable_registry_or_missing_ledger(self):
        self.lab.registry.failure = ProblemError("CHAIN_UNREACHABLE")
        self.assertEqual(self.suspend().status_code, 503)
        self.lab.registry.failure = None
        self.lab.app.state.membership.ledger = None
        self.assertEqual(self.suspend().status_code, 503)

    # ------------------------------------------------------------------ CA4
    def test_audit_keeps_admission_and_suspension_and_erases_nothing(self):
        key = str(uuid.uuid4())
        operation = self.suspend(key=key).json()["operation_id"]
        self.confirm_on_chain(operation)
        self.suspend(key=key)
        actions = self.audit()
        self.assertIn("approval_confirmed", actions)
        self.assertEqual([a for a in actions if a.startswith("suspension_")],
                         ["suspension_requested", "suspension_submitted", "suspension_confirmed"])
        # L'admission reste approuvée : historique et projection d'annuaire conservés.
        self.assertEqual(self.lab.detail(self.client, self.request_id).json()["status"], "approved")
        self.assertIsNotNone(self.lab.app.state.membership.approved_admission(self.org_id))


if __name__ == "__main__":
    unittest.main()
