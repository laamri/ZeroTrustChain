"""US-015 : client du service blockchain de D (jeton service:admin, idempotence, classement des erreurs)."""
from pathlib import Path
import json
import tempfile
import unittest

import httpx
import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.membership.config import MembershipConfigError, MembershipSettings
from app.membership.ledger import HttpLedger, LedgerRejected, LedgerUnavailable, ManifestChain
from support import ROOT
from ztc_auth import ProblemError

OPERATION = "6f1c2a7e-9b1d-4c3e-8f2a-1b2c3d4e5f60"
ORG = "0x" + "ab" * 32
ACCOUNT = "0x" + "cd" * 20


class LedgerClientTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="admission-ledger-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.requests = []
        self.reply = lambda request: httpx.Response(202, json={"operation_id": OPERATION, "state": "submitted"})

    def ledger(self):
        settings = MembershipSettings(database=self.directory / "m.sqlite3", ledger_url="http://blockchain-org-d:8003",
                                      caller_key_file=self.directory / "caller-admin.key",
                                      caller_public_dir=self.directory / "callers")
        ledger = HttpLedger.from_settings(settings)

        def handler(request):
            self.requests.append(request)
            return self.reply(request)

        ledger.client = httpx.Client(transport=httpx.MockTransport(handler))
        return ledger

    def test_submission_uses_a_caller_token_the_blockchain_service_can_verify(self):
        task = self.ledger().submit(OPERATION, ORG, ACCOUNT)
        self.assertEqual(task, {"operation_id": OPERATION, "state": "submitted"})
        request = self.requests[0]
        self.assertEqual(str(request.url), "http://blockchain-org-d:8003/internal/chain/transactions")
        self.assertEqual(request.headers["Idempotency-Key"], OPERATION)
        self.assertEqual(json.loads(request.content), {"action": "register_org", "org_id": ORG, "account": ACCOUNT})
        token = request.headers["Authorization"].removeprefix("Bearer ")
        public = load_pem_public_key((self.directory / "callers" / "admin.pub").read_bytes())
        claims = jwt.decode(token, public, algorithms=["EdDSA"], audience="ztc:blockchain")
        self.assertEqual((claims["role"], claims["typ"]), ("service:admin", "service-call"))
        self.assertEqual(jwt.get_unverified_header(token)["kid"], "admin")
        self.assertFalse((self.directory / "callers" / "caller-admin.key").exists())

    def test_unknown_task_unreachable_service_and_refusals_are_distinguished(self):
        ledger = self.ledger()
        self.reply = lambda request: httpx.Response(404, json={"code": "NOT_FOUND"})
        self.assertIsNone(ledger.get(OPERATION))
        for status in (500, 502, 503, 429):
            self.reply = lambda request, status=status: httpx.Response(status, json={"code": "X"})
            with self.assertRaises(LedgerUnavailable):
                ledger.submit(OPERATION, ORG, ACCOUNT)
        self.reply = lambda request: httpx.Response(202, json={"state": "inconnu"})
        with self.assertRaises(LedgerUnavailable):
            ledger.submit(OPERATION, ORG, ACCOUNT)
        self.reply = lambda request: httpx.Response(403, json={"code": "ROLE_FORBIDDEN"})
        with self.assertRaises(LedgerRejected) as refused:
            ledger.submit(OPERATION, ORG, ACCOUNT)
        self.assertEqual(refused.exception.code, "ROLE_FORBIDDEN")

        def unreachable(request):
            raise httpx.ConnectError("refusé")
        self.reply = unreachable
        with self.assertRaises(LedgerUnavailable):
            ledger.get(OPERATION)

    def test_configuration_is_checked(self):
        self.assertIsNone(HttpLedger.from_settings(MembershipSettings(database=self.directory / "m.sqlite3")))
        with self.assertRaises(MembershipConfigError):
            MembershipSettings(database=self.directory / "m.sqlite3", ledger_url="http://user:pw@host:1")
        with self.assertRaises(MembershipConfigError):
            MembershipSettings(database=self.directory / "m.sqlite3", ledger_url="http://host:8003")


class ManifestChainTest(unittest.TestCase):
    def test_chain_context_comes_from_the_deployment_manifest(self):
        path = ROOT / "Docs/contracts/v1/examples/valid/deployment-manifest.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        chain_id, registry = ManifestChain(manifest["chain"]["chain_id"], path).context()
        self.assertEqual(chain_id, manifest["chain"]["chain_id"])
        self.assertEqual(registry, manifest["contracts"]["OrganizationRegistry"]["address"].lower())
        for broken in (ManifestChain(manifest["chain"]["chain_id"], None), ManifestChain(1, path),
                       ManifestChain(manifest["chain"]["chain_id"], path.parent / "absent.json")):
            with self.assertRaises(ProblemError) as error:
                broken.context()
            self.assertEqual(error.exception.code, "CHAIN_UNREACHABLE")


if __name__ == "__main__":
    unittest.main()
