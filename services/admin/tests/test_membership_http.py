"""US-014 : dépôt, suivi par jeton, isolation, doublons, refus et limitation."""
import concurrent.futures
from contextlib import closing
from datetime import timedelta
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric import ed25519

from membership_support import BASE, MembershipLab, application
from support import A, B


class MembershipHttpTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="membership-http-")
        self.addCleanup(self.temporary.cleanup)
        self.lab = MembershipLab(self.temporary.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)

    def error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["content-type"], "application/problem+json")
        self.assertEqual(response.json()["code"], code)
        return response.json()

    def rows(self):
        with closing(sqlite3.connect(self.lab.membership.database)) as db:
            return db.execute("SELECT * FROM membership_requests").fetchall()

    # ---------------------------------------------------------------- critère 1 : demande valide
    def test_valid_request_gets_identifier_pending_status_and_one_time_token(self):
        response = self.lab.submit(self.client)
        self.assertEqual(response.status_code, 201, response.text)
        created = response.json()
        self.assertEqual(set(created), {"request_id", "status", "tracking_token", "tracking_expires_at"})
        self.assertEqual(created["status"], "pending")
        self.assertRegex(created["tracking_token"], r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(created["tracking_expires_at"], "2027-03-09T10:00:00Z")  # 90 jours
        self.assertEqual(response.headers["location"], f"{BASE}/{created['request_id']}/status")
        self.assertEqual(response.headers["cache-control"], "no-store")

        followed = self.lab.follow(self.client, created["request_id"], created["tracking_token"])
        self.assertEqual(followed.status_code, 200, followed.text)
        self.assertEqual(followed.json(), {"request_id": created["request_id"], "status": "pending",
                                           "submitted_at": "2026-12-09T10:00:00Z",
                                           "updated_at": "2026-12-09T10:00:00Z",
                                           "account_proof_verified": False})

    def test_tracking_token_is_stored_only_as_a_digest(self):
        token = self.lab.submit(self.client).json()["tracking_token"]
        database = self.lab.membership.database
        content = b"".join(p.read_bytes() for p in database.parent.glob(database.name + "*"))
        self.assertNotIn(token.encode(), content)

    # ---------------------------------------------------------------- critère 2 : isolation
    def test_requester_cannot_read_another_request_with_its_token(self):
        first = self.lab.submit(self.client, application(1)).json()
        second = self.lab.submit(self.client, application(2)).json()
        refused = self.lab.follow(self.client, second["request_id"], first["tracking_token"])
        unknown = self.lab.follow(self.client, "00000000-0000-4000-8000-000000000000", first["tracking_token"])
        # Même réponse pour une demande existante d'un autre et une demande inconnue : aucun indice.
        self.assertEqual(self.error(refused, 401, "UNAUTHENTICATED")["detail"],
                         self.error(unknown, 401, "UNAUTHENTICATED")["detail"])

    def test_tracking_response_never_contains_supporting_data(self):
        created = self.lab.submit(self.client).json()
        text = self.lab.follow(self.client, created["request_id"], created["tracking_token"]).text
        for secret in ("Entreprise Exemple", "securite1@", "BEGIN PUBLIC KEY", "0x" + "0" * 39 + "1",
                       created["tracking_token"]):
            self.assertNotIn(secret, text)

    def test_tracking_token_does_not_open_coordinator_routes(self):
        created = self.lab.submit(self.client).json()
        bearer = {"Authorization": "Bearer " + created["tracking_token"]}
        self.error(self.client.get(BASE, headers=bearer), 401, "UNAUTHENTICATED")
        self.error(self.client.get(f"{BASE}/{created['request_id']}", headers=bearer), 401, "UNAUTHENTICATED")

    def test_only_the_coordinator_sees_supporting_data(self):
        created = self.lab.submit(self.client).json()
        detail = f"{BASE}/{created['request_id']}"
        self.error(self.client.get(BASE), 401, "UNAUTHENTICATED")
        self.error(self.client.get(detail), 401, "UNAUTHENTICATED")
        for role in ("org_admin", "contributor", "reader", "admin"):
            self.error(self.client.get(detail, headers=self.lab.coordinator(role)), 403, "ROLE_FORBIDDEN")
        # Jeton d'une autre organisation, d'une autre clé ou pour un autre service : refusé.
        self.error(self.client.get(detail, headers=self.lab.coordinator(org_id=A)), 403, "ACCESS_DENIED")
        forged = ed25519.Ed25519PrivateKey.generate()
        self.error(self.client.get(detail, headers=self.lab.coordinator(key=forged)), 401, "UNAUTHENTICATED")
        self.error(self.client.get(detail, headers=self.lab.coordinator(slug="org-b")), 401, "UNAUTHENTICATED")
        self.error(self.client.get(detail, headers=self.lab.coordinator(audience="sharing")), 401, "UNAUTHENTICATED")

        listed = self.client.get(BASE, headers=self.lab.coordinator())
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertEqual([i["request_id"] for i in listed.json()["items"]], [created["request_id"]])
        full = self.client.get(detail, headers=self.lab.coordinator())
        self.assertEqual(full.status_code, 200, full.text)
        self.assertEqual(full.json()["contact_email"], "securite1@exemple1.test")
        self.assertNotIn("tracking", full.text)

    def test_list_is_filtered_by_status_and_oldest_first(self):
        first = self.lab.submit(self.client, application(1)).json()
        self.lab.clock.now += timedelta(minutes=1)
        second = self.lab.submit(self.client, application(2)).json()
        listed = self.client.get(BASE, headers=self.lab.coordinator()).json()["items"]
        self.assertEqual([i["request_id"] for i in listed], [first["request_id"], second["request_id"]])
        self.assertEqual(self.client.get(BASE + "?status=rejected", headers=self.lab.coordinator()).json(),
                         {"items": []})
        self.error(self.client.get(BASE + "?status=active", headers=self.lab.coordinator()), 422,
                   "VALIDATION_FAILED")
        self.error(self.client.get(BASE + "/pas-un-uuid", headers=self.lab.coordinator()), 404, "NOT_FOUND")

    # ---------------------------------------------------------------- critère 3 : aucun droit
    def test_pending_request_grants_no_publication_or_package_right(self):
        created = self.lab.submit(self.client).json()
        self.assertNotIn("org_id", created)
        # Ni admission approuvée, ni entrée d'annuaire : la demande ne vit que dans la base des demandes.
        with closing(sqlite3.connect(self.lab.settings.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM directory_keys").fetchone()[0], 0)
        self.assertEqual(self.client.get(f"/internal/admin/admissions/{B}/approved-key").status_code, 404)
        # Le jeton de suivi n'est pas une identité d'organisation pour l'annuaire.
        bearer = {"Authorization": "Bearer " + created["tracking_token"]}
        directory = self.client.post(f"/api/v1/directory/organizations/{B}/encryption-keys", headers=bearer,
                                     json={"operation_id": "00000000-0000-4000-8000-000000000001"})
        self.error(directory, 401, "UNAUTHENTICATED")
        self.assertEqual([r[1] for r in self.rows()], ["pending"])

    # ---------------------------------------------------------------- critère 4 : refus cohérents
    def test_invalid_requests_are_refused_with_pointers_and_store_nothing(self):
        cases = {
            "/legal_name": application(legal_name="   "),
            "/contact_email": application(contact_email="pas-un-email"),
            "/display_name": application(display_name="<script>"),
            "/exchange_endpoint": application(exchange_endpoint="http://exemple.test"),
            "/publisher_account": application(publisher_account="0x" + "0" * 40),
            "/encryption_key/public_key_pem": application(encryption_key={
                **application()["encryption_key"], "public_key_pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n"
                                                                     "-----END PUBLIC KEY-----\n"}),
            "/encryption_key/fingerprint_sha256": application(encryption_key={
                **application()["encryption_key"], "fingerprint_sha256": "0x" + "1" * 64}),
            "/request_signing_key/public_key": application(request_signing_key={
                **application()["request_signing_key"], "public_key": "A" * 42 + "B"}),  # base64url non canonique
            "/request_signing_key/public_key ": application(request_signing_key={
                **application()["request_signing_key"], "public_key": "A" * 43}),  # clé nulle
            "": {**application(), "role": "coordinator"},
        }
        for pointer, body in cases.items():
            with self.subTest(pointer=pointer):
                problem = self.error(self.lab.submit(self.client, body), 422, "VALIDATION_FAILED")
                self.assertIn(pointer.strip(), [e["pointer"] for e in problem["errors"]])
                self.assertNotIn("<script>", str(problem))
            self.lab.clock.now += timedelta(hours=1)  # rester sous la limite de dépôts
        self.assertEqual(self.rows(), [])
        missing = self.error(self.lab.submit(self.client, {"legal_name": "X", "encryption_key": {}}), 422,
                             "VALIDATION_FAILED")
        pointers = [e["pointer"] for e in missing["errors"]]
        self.assertIn("/contact_email", pointers)
        self.assertIn("/encryption_key/public_key_pem", pointers)
        self.assertNotIn("", pointers)
        self.error(self.client.post(BASE, content=b"{", headers={"Content-Type": "application/json"}), 422,
                   "VALIDATION_FAILED")
        self.error(self.client.post(BASE, content=b"x", headers={"Content-Type": "text/plain"}), 422,
                   "VALIDATION_FAILED")

    def test_active_duplicate_is_refused_on_each_identity_field(self):
        self.assertEqual(self.lab.submit(self.client, application(1)).status_code, 201)
        same = application(1)
        for field, value in (("publisher_account", same["publisher_account"].upper().replace("0X", "0x")),
                             ("legal_name", "  entreprise  EXEMPLE 1 sas "),
                             ("contact_email", "SECURITE1@EXEMPLE1.TEST")):
            with self.subTest(field=field):
                body = application(2, **{field: value})
                problem = self.error(self.lab.submit(self.client, body), 409, "CONFLICT")
                self.assertEqual(problem["errors"][0]["pointer"], "/" + field)
        self.assertEqual(len(self.rows()), 1)

    def test_decided_request_no_longer_blocks_a_new_one(self):
        self.lab.submit(self.client, application(1))
        with closing(sqlite3.connect(self.lab.membership.database)) as db:
            db.execute("UPDATE membership_requests SET status = 'rejected'")
            db.commit()
        self.assertEqual(self.lab.submit(self.client, application(1)).status_code, 201)

    def test_concurrent_duplicates_create_a_single_request(self):
        lab = MembershipLab(self.temporary.name + "/concurrent", submissions_per_window=50)
        body = application(7)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            def submit(_):
                with lab.client() as client:
                    return lab.submit(client, {**body, "request_signing_key": application(7)["request_signing_key"]})
            statuses = sorted(r.status_code for r in pool.map(submit, range(8)))
        self.assertEqual(statuses, [201] + [409] * 7)

    # ---------------------------------------------------------------- jeton : expiration, révocation, format
    def test_expired_revoked_and_malformed_tokens_are_refused_identically(self):
        created = self.lab.submit(self.client).json()
        request_id, token = created["request_id"], created["tracking_token"]
        details = set()
        for header in ({}, {"Authorization": "Basic " + token}, {"Authorization": "Bearer abc"},
                       {"Authorization": "Bearer " + token[:-1] + ("A" if token[-1] != "A" else "B")}):
            details.add(self.error(self.client.get(f"{BASE}/{request_id}/status", headers=header), 401,
                                   "UNAUTHENTICATED")["detail"])
        details.add(self.error(self.lab.follow(self.client, "pas-un-uuid", token), 401, "UNAUTHENTICATED")["detail"])

        self.lab.clock.now += timedelta(days=89, hours=23)
        self.assertEqual(self.lab.follow(self.client, request_id, token).status_code, 200)
        self.lab.clock.now += timedelta(hours=1)
        details.add(self.error(self.lab.follow(self.client, request_id, token), 401, "UNAUTHENTICATED")["detail"])

        self.lab.clock.now -= timedelta(days=30)
        self.assertEqual(self.lab.follow(self.client, request_id, token).status_code, 200)
        self.lab.app.state.membership.store.revoke_tracking(request_id, "2026-12-10T00:00:00Z")
        details.add(self.error(self.lab.follow(self.client, request_id, token), 401, "UNAUTHENTICATED")["detail"])
        self.assertEqual(len(details), 1)

    # ---------------------------------------------------------------- limitation des tentatives
    def test_repeated_submissions_are_rate_limited(self):
        for n in range(1, 6):
            self.assertEqual(self.lab.submit(self.client, application(n)).status_code, 201)
        limited = self.lab.submit(self.client, application(6))
        self.error(limited, 429, "RATE_LIMITED")
        self.assertGreater(int(limited.headers["retry-after"]), 0)
        self.assertEqual(len(self.rows()), 5)
        self.lab.clock.now += timedelta(hours=1, seconds=1)
        self.assertEqual(self.lab.submit(self.client, application(6)).status_code, 201)

    def test_tracking_reads_are_rate_limited(self):
        created = self.lab.submit(self.client).json()
        for _ in range(30):
            self.assertEqual(self.lab.follow(self.client, created["request_id"], created["tracking_token"]).status_code,
                             200)
        self.error(self.lab.follow(self.client, created["request_id"], created["tracking_token"]), 429,
                   "RATE_LIMITED")
        self.lab.clock.now += timedelta(minutes=1, seconds=1)
        self.assertEqual(self.lab.follow(self.client, created["request_id"], created["tracking_token"]).status_code,
                         200)

    # ---------------------------------------------------------------- transport
    def test_plain_http_is_refused_before_reading_the_request(self):
        from fastapi.testclient import TestClient
        with TestClient(self.lab.app, base_url="http://consortium.test") as client:
            self.error(client.post(BASE, json=application()), 401, "UNAUTHENTICATED")
        self.assertEqual(self.rows(), [])


if __name__ == "__main__":
    unittest.main()
