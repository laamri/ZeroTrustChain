"""Environnement de test de l'admission (US-015) : service blockchain, registre et chaîne simulés."""
import threading
import uuid

from eth_account import Account
from eth_account.messages import encode_defunct

from app.directory.domain import RegistryOrganization
from app.membership.ledger import LedgerUnavailable
from membership_support import BASE, MembershipLab, application

CHAIN_ID = 20261
REGISTRY = "0x" + "12" * 20


class FakeChain:
    def __init__(self, chain_id=CHAIN_ID, registry=REGISTRY):
        self.chain_id, self.registry = chain_id, registry

    def context(self):
        return self.chain_id, self.registry


class FakeLedger:
    """Service blockchain de D : tâches idempotentes par operation_id, comme US-013."""

    def __init__(self):
        self.tasks, self.submits, self.failure, self.lock = {}, [], None, threading.Lock()
        self.actions = []

    def submit(self, operation_id, org_id, account):
        if self.failure:
            raise self.failure
        with self.lock:
            self.submits.append({"operation_id": operation_id, "org_id": org_id, "account": account})
            task = self.tasks.setdefault(operation_id, {"operation_id": operation_id, "state": "submitted",
                                                        "tx_hash": "0x" + uuid.uuid4().hex * 2})
            return dict(task)

    def submit_action(self, operation_id, body):
        """Commande de gouvernance générique (US-035 : suspend_org)."""
        if self.failure:
            raise self.failure
        with self.lock:
            self.actions.append({"operation_id": operation_id, **body})
            task = self.tasks.setdefault(operation_id, {"operation_id": operation_id, "state": "submitted",
                                                        "tx_hash": "0x" + uuid.uuid4().hex * 2})
            return dict(task)

    def get(self, operation_id):
        if self.failure:
            raise self.failure
        task = self.tasks.get(operation_id)
        return dict(task) if task else None

    def update(self, operation_id, **values):
        self.tasks[operation_id].update(values)

    def lose_connection(self):
        self.failure = LedgerUnavailable("coupure")


class AdmissionLab(MembershipLab):
    def __init__(self, directory, *, ledger="fake", chain="fake", **settings):
        self.ledger = FakeLedger() if ledger == "fake" else ledger
        super().__init__(directory, ledger=self.ledger, chain=FakeChain() if chain == "fake" else chain, **settings)
        self.accounts = {}

    def applicant(self, client, n=1, **overrides):
        """Dépose une demande dont le compte de publication est une vraie clé secp256k1 jetable."""
        account = Account.create()
        body = application(n, publisher_account=account.address, **overrides)
        created = self.submit(client, body).json()
        self.accounts[created["request_id"]] = account
        return created["request_id"], created["tracking_token"], account

    @staticmethod
    def challenge(client, request_id, token):
        return client.post(f"{BASE}/{request_id}/account-challenge", headers={"Authorization": f"Bearer {token}"})

    @staticmethod
    def sign(account, message):
        return "0x" + account.sign_message(encode_defunct(text=message)).signature.hex().removeprefix("0x")

    def prove(self, client, request_id, token, account=None, *, challenge=None):
        challenge = challenge or self.challenge(client, request_id, token).json()
        signer = account or self.accounts[request_id]
        return client.post(f"{BASE}/{request_id}/account-proof", headers={"Authorization": f"Bearer {token}"},
                           json={"nonce": challenge["nonce"], "signature": self.sign(signer, challenge["message"])})

    def ready(self, client, n=1):
        request_id, token, account = self.applicant(client, n)
        assert self.prove(client, request_id, token).status_code == 200
        return request_id, token, account

    def decide(self, client, request_id, body, key=None, headers=None):
        headers = {**(headers or self.coordinator()), "Idempotency-Key": key or str(uuid.uuid4())}
        return client.patch(f"{BASE}/{request_id}", json=body, headers=headers)

    @staticmethod
    def approval(slug="org-e", reason="Kbis et attestation vérifiés."):
        return {"decision": "approve", "reason": reason, "org_slug": slug, "documents_verified": True}

    def detail(self, client, request_id):
        return client.get(f"{BASE}/{request_id}", headers=self.coordinator())

    def register_on_chain(self, org_id, account, active=True):
        self.registry.records[org_id] = RegistryOrganization(account.lower(), active)
