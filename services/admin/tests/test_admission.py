"""US-015 : preuve de contrôle du compte, décision du coordinateur, transaction, reprise et audit."""
import concurrent.futures
from contextlib import closing
from datetime import timedelta
import json
import sqlite3
import tempfile
import unittest
import uuid

from eth_account import Account

from admission_support import CHAIN_ID, REGISTRY, AdmissionLab
from app.membership.ledger import LedgerRejected, LedgerUnavailable
from app.membership.service import enrollment_digest
from membership_support import BASE, application


class AdmissionTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="admission-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = AdmissionLab(self.temporary.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)

    def error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["content-type"], "application/problem+json")
        self.assertEqual(response.json()["code"], code)
        return response.json()

    def approve(self, request_id, slug="org-e", key=None):
        return self.lab.decide(self.client, request_id, self.lab.approval(slug), key)

    def detail(self, request_id):
        response = self.lab.detail(self.client, request_id)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    # ---------------------------------------------------------------- preuve de contrôle du compte
    def test_challenge_binds_chain_registry_request_dossier_nonce_and_expiry(self):
        request_id, token, account = self.lab.applicant(self.client)
        response = self.lab.challenge(self.client, request_id, token)
        self.assertEqual(response.status_code, 201, response.text)
        challenge = response.json()
        record = self.lab.app.state.membership.store.get(request_id)
        parts = challenge["message"].split("|")
        self.assertEqual(parts, ["CTI-SHARE/v1", "account-proof", str(CHAIN_ID), REGISTRY, request_id,
                                 account.address.lower(), enrollment_digest(record), challenge["nonce"],
                                 challenge["expires_at"]])
        self.assertEqual(challenge["expires_at"], "2026-12-09T10:15:00Z")
        self.assertNotEqual(self.lab.challenge(self.client, request_id, token).json()["nonce"], challenge["nonce"])

    def test_valid_proof_is_recorded_and_visible_to_the_applicant(self):
        request_id, token, _ = self.lab.applicant(self.client)
        self.assertFalse(self.lab.follow(self.client, request_id, token).json()["account_proof_verified"])
        proved = self.lab.prove(self.client, request_id, token)
        self.assertEqual(proved.status_code, 200, proved.text)
        self.assertEqual(proved.json(), {"request_id": request_id, "account_proof_verified": True,
                                         "verified_at": "2026-12-09T10:00:00Z"})
        self.assertTrue(self.lab.follow(self.client, request_id, token).json()["account_proof_verified"])
        self.assertEqual(self.detail(request_id)["account_proof"],
                         {"verified": True, "verified_at": "2026-12-09T10:00:00Z"})

    def test_invalid_proofs_are_refused_identically_and_nonces_are_single_use(self):
        request_id, token, account = self.lab.applicant(self.client)
        other_id, other_token, _ = self.lab.applicant(self.client, 2)
        details = set()
        # Signature d'un autre compte (usurpation du compte déclaré).
        details.add(self.error(self.lab.prove(self.client, request_id, token, Account.create()), 422,
                               "VALIDATION_FAILED")["detail"])
        # Nonce réutilisé après un refus.
        challenge = self.lab.challenge(self.client, request_id, token).json()
        bad = {"nonce": challenge["nonce"], "signature": self.lab.sign(Account.create(), challenge["message"])}
        self.error(self.client.post(f"{BASE}/{request_id}/account-proof", json=bad,
                                    headers={"Authorization": f"Bearer {token}"}), 422, "VALIDATION_FAILED")
        details.add(self.error(self.lab.prove(self.client, request_id, token, challenge=challenge), 422,
                               "VALIDATION_FAILED")["detail"])
        # Nonce expiré.
        challenge = self.lab.challenge(self.client, request_id, token).json()
        self.lab.clock.now += timedelta(minutes=15)
        details.add(self.error(self.lab.prove(self.client, request_id, token, challenge=challenge), 422,
                               "VALIDATION_FAILED")["detail"])
        # Défi d'une autre demande présenté sur celle-ci.
        foreign = self.lab.challenge(self.client, other_id, other_token).json()
        details.add(self.error(self.lab.prove(self.client, request_id, token, account, challenge=foreign), 422,
                               "VALIDATION_FAILED")["detail"])
        # Signature d'un message modifié (autre chaîne).
        challenge = self.lab.challenge(self.client, request_id, token).json()
        forged = challenge["message"].replace(f"|{CHAIN_ID}|", "|1|")
        body = {"nonce": challenge["nonce"], "signature": self.lab.sign(account, forged)}
        details.add(self.error(self.client.post(f"{BASE}/{request_id}/account-proof", json=body,
                                                headers={"Authorization": f"Bearer {token}"}),
                               422, "VALIDATION_FAILED")["detail"])
        self.assertEqual(len(details), 1)
        self.assertFalse(self.detail(request_id)["account_proof"]["verified"])
        # Jeton d'une autre demande, ou absent : même refus que le suivi.
        self.error(self.lab.challenge(self.client, request_id, other_token), 401, "UNAUTHENTICATED")
        self.error(self.client.post(f"{BASE}/{request_id}/account-challenge"), 401, "UNAUTHENTICATED")

    def test_challenge_needs_the_chain_manifest(self):
        lab = AdmissionLab(self.temporary.name + "/sans-chaine", chain=None)
        with lab.client() as client:
            request_id, token, _ = lab.applicant(client)
            self.error(lab.challenge(client, request_id, token), 503, "CHAIN_UNREACHABLE")

    # ---------------------------------------------------------------- décision : accès et préconditions
    def test_only_the_coordinator_decides(self):
        request_id, _, _ = self.lab.ready(self.client)
        self.error(self.client.patch(f"{BASE}/{request_id}", json=self.lab.approval(),
                                     headers={"Idempotency-Key": str(uuid.uuid4())}), 401, "UNAUTHENTICATED")
        for role in ("reader", "contributor", "org_admin"):
            self.error(self.lab.decide(self.client, request_id, self.lab.approval(),
                                       headers=self.lab.coordinator(role)), 403, "ROLE_FORBIDDEN")
        self.assertEqual(self.lab.ledger.submits, [])
        self.assertEqual(self.detail(request_id)["status"], "pending")

    def test_approval_preconditions_are_enforced_before_any_transaction(self):
        request_id, token, _ = self.lab.applicant(self.client)
        problem = self.error(self.approve(request_id), 409, "CONFLICT")
        self.assertEqual(problem["errors"][0]["pointer"], "/account_proof")
        self.assertEqual(self.lab.prove(self.client, request_id, token).status_code, 200)
        cases = [
            {"decision": "approve", "reason": "ok", "org_slug": "org-e", "documents_verified": False},
            {"decision": "approve", "reason": "ok", "documents_verified": True},
            {"decision": "approve", "reason": "ok", "org_slug": "Org E", "documents_verified": True},
            {"decision": "approve", "reason": "   ", "org_slug": "org-e", "documents_verified": True},
            {"decision": "approve", "reason": "ok", "org_slug": "org-d", "documents_verified": True},
            {"decision": "reject", "reason": "ok", "org_slug": "org-e"},
            {"decision": "approve", "org_slug": "org-e", "documents_verified": True},
        ]
        for body in cases:
            self.error(self.lab.decide(self.client, request_id, body), 422, "VALIDATION_FAILED")
        self.error(self.lab.decide(self.client, request_id, self.lab.approval(), key="pas-un-uuid"), 422,
                   "VALIDATION_FAILED")
        self.error(self.lab.decide(self.client, str(uuid.uuid4()), self.lab.approval()), 404, "NOT_FOUND")
        self.assertEqual(self.lab.ledger.submits, [])
        self.assertEqual(self.detail(request_id)["status"], "pending")

    def test_without_blockchain_service_nothing_changes(self):
        lab = AdmissionLab(self.temporary.name + "/sans-blockchain", ledger=None)
        with lab.client() as client:
            request_id, _, _ = lab.ready(client)
            self.error(lab.decide(client, request_id, lab.approval()), 503, "CHAIN_UNREACHABLE")
            self.assertEqual(lab.detail(client, request_id).json()["status"], "pending")

    # ---------------------------------------------------------------- confirmation
    def test_company_becomes_active_only_once_admitted_in_the_registry(self):
        request_id, token, account = self.lab.ready(self.client)
        started = self.approve(request_id)
        self.assertEqual(started.status_code, 202, started.text)
        admission = started.json()["admission"]
        self.assertEqual(started.json()["status"], "approving")
        self.assertRegex(admission["org_id"], r"^0x[0-9a-f]{64}$")
        self.assertEqual(admission["tx_state"], "submitted")
        self.assertEqual(self.lab.ledger.submits, [{"operation_id": admission["operation_id"],
                                                    "org_id": admission["org_id"],
                                                    "account": account.address.lower()}])
        self.assertEqual(self.lab.follow(self.client, request_id, token).json()["status"], "approving")
        # Confirmée mais absente du registre : pas d'activation.
        self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=42)
        blocked = self.detail(request_id)
        self.assertEqual(blocked["status"], "approving")
        self.assertIn("non concordant", blocked["admission"]["last_error"])
        self.assertIsNone(self.lab.app.state.membership.approved_admission(admission["org_id"]))
        # Compte associé à un autre org_id ou suspendu : toujours pas d'activation.
        self.lab.register_on_chain(admission["org_id"], Account.create().address)
        self.assertEqual(self.detail(request_id)["status"], "approving")
        self.lab.register_on_chain(admission["org_id"], account.address, active=False)
        self.assertEqual(self.detail(request_id)["status"], "approving")
        self.lab.register_on_chain(admission["org_id"], account.address)
        approved = self.detail(request_id)
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["admission"]["tx_state"], "confirmed")
        self.assertEqual(approved["admission"]["block_number"], 42)
        self.assertEqual(approved["admission"]["approved_at"], "2026-12-09T10:00:00Z")
        self.assertEqual(self.lab.follow(self.client, request_id, token).json()["status"], "approved")
        self.assertEqual(self.lab.ledger.submits[1:], [])

    def test_approved_projection_matches_the_directory_admission_shape(self):
        request_id, _, account = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=7)
        self.lab.register_on_chain(admission["org_id"], account.address)
        self.assertEqual(self.detail(request_id)["status"], "approved")
        projection = self.lab.app.state.membership.approved_admission(admission["org_id"])
        record = self.lab.app.state.membership.store.get(request_id)
        self.assertEqual(projection, {
            "schema_version": 1, "decision": "approved", "org_id": admission["org_id"],
            "publisher_account": account.address.lower(), "org_slug": "org-e",
            "approved_encryption_public_key_pem": record["encryption_key"]["public_key_pem"],
            "request_signing_keys": [{k: record["request_signing_key"][k]
                                      for k in ("kid", "alg", "public_key", "not_before")}]})
        self.assertIsNone(self.lab.app.state.membership.approved_admission("0x" + "00" * 32))

    def test_registry_receives_only_the_opaque_identifier_and_the_account(self):
        request_id, _, _ = self.lab.ready(self.client)
        self.approve(request_id)
        record = self.lab.app.state.membership.store.get(request_id)
        sent = json.dumps(self.lab.ledger.submits)
        for personal in (record["legal_name"], record["contact_email"], record["display_name"],
                         record["exchange_endpoint"], "Kbis"):
            self.assertNotIn(personal, sent)

    # ---------------------------------------------------------------- échecs
    def test_reverted_transaction_returns_to_pending_and_retry_keeps_the_org_id(self):
        request_id, _, account = self.lab.ready(self.client)
        first = self.approve(request_id).json()["admission"]
        self.lab.ledger.update(first["operation_id"], state="reverted", revert_reason="PublisherAlreadyRegistered")
        failed = self.detail(request_id)
        self.assertEqual(failed["status"], "pending")
        self.assertEqual(failed["admission"]["tx_state"], "reverted")
        self.assertIn("PublisherAlreadyRegistered", failed["admission"]["last_error"])
        self.assertNotIn("decision", failed)
        retry = self.approve(request_id, slug="org-e2").json()["admission"]
        self.assertEqual(retry["org_id"], first["org_id"])
        self.assertNotEqual(retry["operation_id"], first["operation_id"])
        self.assertEqual(retry["attempts"], 2)
        self.assertEqual(retry["org_slug"], "org-e2")
        self.lab.ledger.update(retry["operation_id"], state="confirmed")
        self.lab.register_on_chain(first["org_id"], account.address)
        self.assertEqual(self.detail(request_id)["status"], "approved")

    def test_refusal_by_the_blockchain_service_is_a_definitive_failure(self):
        request_id, _, _ = self.lab.ready(self.client)
        self.lab.ledger.failure = LedgerRejected("ROLE_FORBIDDEN")
        result = self.approve(request_id).json()
        self.assertEqual(result["status"], "pending")
        self.assertIn("ROLE_FORBIDDEN", result["admission"]["last_error"])

    def test_unknown_result_stays_approving_and_is_resumed_without_duplicate(self):
        request_id, _, account = self.lab.ready(self.client)
        self.lab.ledger.lose_connection()
        key = str(uuid.uuid4())
        started = self.lab.decide(self.client, request_id, self.lab.approval(), key)
        self.assertEqual(started.status_code, 202, started.text)
        self.assertEqual(started.json()["status"], "approving")
        self.assertEqual(started.json()["admission"]["tx_state"], "unknown")
        operation_id = started.json()["admission"]["operation_id"]
        # Toujours injoignable : rien n'est conclu.
        self.assertEqual(self.detail(request_id)["status"], "approving")
        # Retour du service : l'opération jamais reçue est soumise avec le même operation_id.
        self.lab.ledger.failure = None
        resumed = self.lab.decide(self.client, request_id, self.lab.approval(), key).json()
        self.assertEqual(resumed["admission"]["operation_id"], operation_id)
        self.assertEqual(resumed["admission"]["tx_state"], "submitted")
        self.assertEqual([s["operation_id"] for s in self.lab.ledger.submits], [operation_id])
        # Nouvelle reprise : la tâche existe, elle est relue et non resoumise.
        self.lab.decide(self.client, request_id, self.lab.approval(), key)
        self.assertEqual(len(self.lab.ledger.submits), 1)
        self.lab.ledger.update(operation_id, state="confirmed")
        self.lab.register_on_chain(resumed["admission"]["org_id"], account.address)
        self.assertEqual(self.lab.decide(self.client, request_id, self.lab.approval(), key).json()["status"],
                         "approved")
        self.assertEqual(len(self.lab.ledger.submits), 1)

    def test_failed_send_that_finally_landed_is_found_on_resume(self):
        request_id, _, account = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        self.lab.ledger.update(admission["operation_id"], state="failed")
        self.assertEqual(self.detail(request_id)["status"], "pending")
        # L'envoi incertain a finalement abouti : le registre fait foi, sans nouvelle transaction.
        self.lab.register_on_chain(admission["org_id"], account.address)
        self.assertEqual(self.detail(request_id)["status"], "approved")
        self.assertEqual(len(self.lab.ledger.submits), 1)
        self.error(self.lab.decide(self.client, request_id, {"decision": "reject", "reason": "trop tard"}), 409,
                   "CONFLICT")

    def test_unreadable_registry_keeps_the_request_approving(self):
        request_id, _, _ = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        self.lab.ledger.update(admission["operation_id"], state="confirmed")
        from ztc_auth import ProblemError
        self.lab.registry.failure = ProblemError("CHAIN_UNREACHABLE")
        result = self.detail(request_id)
        self.assertEqual(result["status"], "approving")
        self.assertIn("Registre illisible", result["admission"]["last_error"])

    def test_restart_resumes_the_existing_admission(self):
        request_id, _, account = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        restarted = AdmissionLab(self.temporary.name, ledger=self.lab.ledger, registry=self.lab.registry)
        self.lab.ledger.update(admission["operation_id"], state="confirmed")
        self.lab.register_on_chain(admission["org_id"], account.address)
        with restarted.client() as client:
            result = restarted.detail(client, request_id).json()
        self.assertEqual(result["status"], "approved")
        self.assertEqual(result["admission"]["org_id"], admission["org_id"])
        self.assertEqual(len(self.lab.ledger.submits), 1)

    # ---------------------------------------------------------------- concurrence et idempotence
    def test_concurrent_approvals_start_a_single_admission(self):
        request_id, _, _ = self.lab.ready(self.client)

        def approve(n):
            with self.lab.client() as client:
                return self.lab.decide(client, request_id, self.lab.approval(f"org-c{n}")).status_code

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            statuses = sorted(pool.map(approve, range(8)))
        self.assertEqual(statuses, [202] + [409] * 7)
        self.assertEqual(len(self.lab.ledger.submits), 1)

    def test_idempotency_key_reuse_with_another_body_or_request_is_refused(self):
        request_id, _, _ = self.lab.ready(self.client)
        other_id, _, _ = self.lab.ready(self.client, 2)
        key = str(uuid.uuid4())
        self.assertEqual(self.lab.decide(self.client, request_id, self.lab.approval(), key).status_code, 202)
        self.error(self.lab.decide(self.client, request_id, self.lab.approval("org-x"), key), 409,
                   "IDEMPOTENCY_CONFLICT")
        self.error(self.lab.decide(self.client, other_id, self.lab.approval(), key), 409, "IDEMPOTENCY_CONFLICT")
        self.error(self.approve(request_id), 409, "CONFLICT")

    def test_org_slug_is_unique_among_admissions(self):
        first, _, _ = self.lab.ready(self.client)
        second, _, _ = self.lab.ready(self.client, 2)
        self.assertEqual(self.approve(first, "org-e").status_code, 202)
        problem = self.error(self.approve(second, "org-e"), 409, "CONFLICT")
        self.assertEqual(problem["errors"][0]["pointer"], "/org_slug")
        self.assertEqual(self.detail(second)["status"], "pending")

    # ---------------------------------------------------------------- refus motivé et doublons
    def test_reasoned_rejection_is_final(self):
        request_id, token, _ = self.lab.applicant(self.client)
        rejected = self.lab.decide(self.client, request_id, {"decision": "reject", "reason": "Justificatifs absents."})
        self.assertEqual(rejected.status_code, 202, rejected.text)
        self.assertEqual(rejected.json()["status"], "rejected")
        self.assertEqual(rejected.json()["decision"]["reason"], "Justificatifs absents.")
        self.assertEqual(self.lab.follow(self.client, request_id, token).json()["status"], "rejected")
        self.error(self.approve(request_id), 409, "CONFLICT")
        self.error(self.lab.decide(self.client, request_id, {"decision": "reject", "reason": "encore"}), 409,
                   "CONFLICT")
        self.error(self.lab.challenge(self.client, request_id, token), 409, "CONFLICT")
        self.assertEqual(self.lab.ledger.submits, [])

    def test_duplicates_stay_blocked_during_approval_and_an_approved_account_is_never_reused(self):
        request_id, _, account = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        duplicate = application(1, publisher_account=Account.create().address)
        self.error(self.lab.submit(self.client, duplicate), 409, "CONFLICT")
        self.lab.ledger.update(admission["operation_id"], state="confirmed")
        self.lab.register_on_chain(admission["org_id"], account.address)
        self.assertEqual(self.detail(request_id)["status"], "approved")
        problem = self.error(self.lab.submit(self.client, application(5, publisher_account=account.address)), 409,
                             "CONFLICT")
        self.assertEqual(problem["errors"][0]["pointer"], "/publisher_account")

    # ---------------------------------------------------------------- audit
    def test_audit_keeps_decision_and_transaction(self):
        request_id, _, account = self.lab.ready(self.client)
        admission = self.approve(request_id).json()["admission"]
        self.lab.ledger.update(admission["operation_id"], state="confirmed", block_number=9)
        self.lab.register_on_chain(admission["org_id"], account.address)
        history = self.detail(request_id)["history"]
        self.assertEqual([h["action"] for h in history], ["submitted", "account_proof_verified", "approval_started",
                                                          "transaction_submitted", "approval_confirmed"])
        started = history[2]
        self.assertIn(admission["org_id"], started["detail"])
        self.assertIn(admission["operation_id"], started["detail"])
        self.assertRegex(started["actor"], r"^[0-9a-f-]{36}$")
        self.assertIn("bloc=9", history[-1]["detail"])
        tx_hash = self.lab.ledger.tasks[admission["operation_id"]]["tx_hash"]
        self.assertIn(tx_hash, history[-1]["detail"])


class MigrationTest(unittest.TestCase):
    V1_SCHEMA = """
        CREATE TABLE membership_requests (
            request_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
            legal_name TEXT NOT NULL, legal_name_key TEXT NOT NULL,
            contact_email TEXT NOT NULL, contact_email_key TEXT NOT NULL,
            display_name TEXT NOT NULL, exchange_endpoint TEXT NOT NULL,
            encryption_key TEXT NOT NULL, request_signing_key TEXT NOT NULL,
            publisher_account TEXT NOT NULL, publisher_account_key TEXT NOT NULL,
            submitted_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            tracking_token_sha256 TEXT NOT NULL UNIQUE CHECK (length(tracking_token_sha256) = 64),
            tracking_expires_at TEXT NOT NULL,
            tracking_revoked_at TEXT);
        CREATE UNIQUE INDEX pending_account ON membership_requests(publisher_account_key) WHERE status = 'pending';
        CREATE UNIQUE INDEX pending_legal_name ON membership_requests(legal_name_key) WHERE status = 'pending';
        CREATE UNIQUE INDEX pending_contact ON membership_requests(contact_email_key) WHERE status = 'pending';
        CREATE INDEX requests_by_status ON membership_requests(status, submitted_at);
        CREATE TABLE membership_hits (bucket TEXT NOT NULL, client TEXT NOT NULL, at REAL NOT NULL);
    """

    def test_us014_database_is_migrated_without_losing_requests_or_tokens(self):
        with tempfile.TemporaryDirectory(prefix="admission-migration-") as directory:
            # Base créée par le code US-014 (schéma v1, user_version 0) avec deux demandes.
            source = AdmissionLab(directory + "/source")
            with source.client() as client:
                kept = [source.submit(client, application(n)).json() for n in (1, 2)]
            rows = []
            with closing(sqlite3.connect(source.membership.database)) as db:
                db.row_factory = sqlite3.Row
                for row in db.execute("SELECT * FROM membership_requests ORDER BY request_id"):
                    rows.append({k: row[k] for k in row.keys() if k in self.V1_COLUMNS})
            database = source.membership.database.parent.parent / "v1" / "membership.sqlite3"
            database.parent.mkdir()
            with closing(sqlite3.connect(database)) as db:
                db.executescript(self.V1_SCHEMA)
                for row in rows:
                    row["status"] = "pending" if row["request_id"] == kept[0]["request_id"] else "rejected"
                    db.execute(f"INSERT INTO membership_requests({', '.join(row)}) VALUES "
                               f"({', '.join('?' for _ in row)})", list(row.values()))
                db.commit()
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
            lab = AdmissionLab(database.parent)
            with lab.client() as client:
                for created, status in zip(kept, ("pending", "rejected")):
                    followed = lab.follow(client, created["request_id"], created["tracking_token"])
                    self.assertEqual(followed.status_code, 200, followed.text)
                    self.assertEqual(followed.json()["status"], status)
                # Les nouvelles contraintes s'appliquent aux lignes migrées.
                self.assertEqual(lab.submit(client, application(1)).status_code, 409)
                self.assertEqual(lab.submit(client, application(2)).status_code, 201)
            with closing(sqlite3.connect(database)) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
                self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name = 'membership_requests_v1'")
                                  .fetchone())

    V1_COLUMNS = ("request_id", "status", "legal_name", "legal_name_key", "contact_email", "contact_email_key",
                  "display_name", "exchange_endpoint", "encryption_key", "request_signing_key", "publisher_account",
                  "publisher_account_key", "submitted_at", "updated_at", "tracking_token_sha256",
                  "tracking_expires_at", "tracking_revoked_at")


if __name__ == "__main__":
    unittest.main()
