"""SCRUM-57 / US-041 : chronologie d'une publication (ordre, filtrage selon les droits, index en retard)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from ztc_auth import ProblemError
from ztc_auth.testing import FakeGateway

from app import main
from app.ledger.store import Task, TxStore
from app.ledger.timeline import TimelineReader

PUB = "0x" + "a1" * 32
OTHER_PUB = "0x" + "a2" * 32
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"  # producteur
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
ORG_C = "0x" + "c3" * 32
HASH_V1, HASH_V2 = "0x" + "c1" * 32, "0x" + "c2" * 32
JUSTIF = "0x" + "e1" * 32


def tx(n: int) -> str:
    return "0x" + f"{n:02x}" * 32


class FakeIndexer:
    confirmations = 0

    def __init__(self):
        self.items: list[dict] = []
        self.checkpoint = 0
        self.degraded = False
        self.broken = False

    def add(self, contract, event, block, args, *, log_index=0):
        self.items.append({"tx_hash": tx(block), "log_index": log_index, "block_number": block, "block_hash": tx(200 + block),
                           "contract": contract, "event": event, "args": args})
        self.checkpoint = max(self.checkpoint, block)

    def events(self):
        if self.broken:
            raise OSError("index.sqlite3 locked")
        return sorted(self.items, key=lambda e: (e["block_number"], e["log_index"]))

    def status(self):
        return {"checkpoint": self.checkpoint, "events": len(self.items), "pending_notifications": 0,
                "degraded": self.degraded, "last_error": None}


class Call:
    def __init__(self, fn):
        self.fn = fn

    def call(self):
        return self.fn()


class Registry:
    """Droits courants relus dans le registre (getVersion, publicationStatus, isRecipient)."""

    def __init__(self):
        self.status = 1
        self.recipients: dict[int, set[str]] = {}
        self.down = False

    def _guard(self):
        if self.down:
            raise ConnectionError("http://user:secret@besu:8545 refused")

    def getVersion(self, pub, version):  # noqa: N802
        def run():
            self._guard()
            return (bytes.fromhex(ORG_A[2:]), "0x" + "aa" * 20, 0, b"\0" * 32, [], self.status, 0, version)
        return Call(run)

    def publicationStatus(self, pub):  # noqa: N802
        return Call(lambda: (self._guard(), self.status)[1])

    def isRecipient(self, pub, version, org):  # noqa: N802
        return Call(lambda: (self._guard(), "0x" + bytes(org).hex() in self.recipients.get(version, set()))[1])


class Eth:
    def __init__(self):
        self.block_number = 20

    def get_block(self, number):
        return {"timestamp": 1_765_000_000 + number}


class FakeLedger:
    def __init__(self, tmp_path):
        self.registry = Registry()
        self.w3 = type("W3", (), {})()
        self.w3.eth = Eth()
        self.store = TxStore(tmp_path / "tx.sqlite3")

    def _contract(self, name):
        assert name == "PublicationRegistry"
        return type("C", (), {"functions": self.registry})()


def published(idx, block, version, recipients, previous=0, digest=HASH_V1):
    idx.add("PublicationRegistry", "PublicationVersionPublished", block,
            {"publicationId": PUB, "version": version, "authorOrgId": ORG_A, "authorAccount": "0x" + "aa" * 20,
             "previousVersion": previous, "ciphertextHash": digest, "recipients": list(recipients), "recordedAt": 1})


@pytest.fixture
def world(tmp_path):
    """V1 (→ B) au bloc 3, destinataires V1 : B → C au bloc 5, V2 (→ B) au bloc 8, évaluation de B au bloc 9,
    retrait au bloc 12 ; plus le bruit d'une autre publication."""
    idx, ledger = FakeIndexer(), FakeLedger(tmp_path)
    published(idx, 3, 1, [ORG_B])
    idx.add("PublicationRegistry", "PublicationRecipientsUpdated", 5,
            {"publicationId": PUB, "version": 1, "actor": "0x" + "aa" * 20, "previousRecipients": [ORG_B],
             "newRecipients": [ORG_C]})
    published(idx, 8, 2, [ORG_B], previous=1, digest=HASH_V2)
    idx.add("AssessmentRegistry", "AssessmentSubmitted", 9,
            {"publicationId": PUB, "version": 2, "assessorOrgId": ORG_B, "assessorAccount": "0x" + "bb" * 20,
             "verdict": 3, "confidence": 40, "justificationHash": JUSTIF, "recordedAt": 2})
    idx.add("PublicationRegistry", "PublicationWithdrawn", 12,
            {"publicationId": PUB, "authorOrgId": ORG_A, "actor": "0x" + "aa" * 20})
    idx.add("PublicationRegistry", "PublicationWithdrawn", 13,
            {"publicationId": OTHER_PUB, "authorOrgId": ORG_B, "actor": "0x" + "bb" * 20})
    idx.checkpoint = 20
    ledger.registry.status = 2
    ledger.registry.recipients = {1: {ORG_C}, 2: {ORG_B}}
    return idx, ledger


def view(world, org):
    idx, ledger = world
    return TimelineReader(ledger, idx, org).timeline(PUB)


# ------------------------------------------------------------------ CA1 / CA2 : ordre et versions conservées
def test_v1_v2_retrait_dans_l_ordre_avec_leurs_transactions(world):
    out = view(world, ORG_A)
    assert [(e["kind"], e.get("version")) for e in out["entries"]] == [
        ("published", 1), ("recipients_updated", 1), ("published", 2), ("assessed", 2), ("withdrawn", None)]
    assert [e["tx"]["tx_hash"] for e in out["entries"]] == [tx(3), tx(5), tx(8), tx(9), tx(12)]
    assert all(e["state"] == "confirmed" for e in out["entries"])
    assert out["entries"][0]["tx"]["confirmed_at"] == "2025-12-06T05:46:43Z"
    assert out["entries"][2]["previous_version"] == 1 and out["entries"][0]["previous_version"] is None
    assert out["current_status"] == "withdrawn" and out["author_org_id"] == ORG_A and out["access"] == "producer"


def test_changement_de_destinataires_ne_fait_pas_disparaitre_la_version(world):
    entries = view(world, ORG_A)["entries"]
    v1 = [e for e in entries if e.get("version") == 1]
    assert [e["kind"] for e in v1] == ["published", "recipients_updated"]
    assert v1[0]["recipients"] == [ORG_B] and v1[0]["ciphertext_hash"] == HASH_V1
    assert v1[1]["previous_recipients"] == [ORG_B] and v1[1]["recipients"] == [ORG_C]


# ------------------------------------------------------------------ CA3 : filtrage selon les droits courants
def test_destinataire_courant_voit_sa_version_sans_la_liste_des_autres(world):
    out = view(world, ORG_B)  # B : retiré de V1, destinataire courant de V2
    assert out["access"] == "recipient"
    v1, update, v2, assessed, _ = out["entries"]
    assert "ciphertext_hash" not in v1 and "recipients" not in v1 and v1["includes_you"] is True
    assert "recipients" not in update and "previous_recipients" not in update and update["includes_you"] is False
    assert v2["ciphertext_hash"] == HASH_V2 and "recipients" not in v2 and v2["recipients_count"] == 1
    assert assessed["verdict"] == "doubtful" and assessed["assessor_org_id"] == ORG_B


def test_sans_droit_de_contenu_aucun_detail_sensible(world):
    idx, ledger = world
    ledger.registry.recipients = {1: set(), 2: {ORG_B}}
    out = view(world, ORG_C)
    assert out["access"] == "metadata"
    sensitive = {"ciphertext_hash", "recipients", "previous_recipients", "verdict", "assessor_org_id", "confidence",
                 "justification_sha256"}
    for entry in out["entries"]:
        assert not sensitive & set(entry), entry
    assert [e["kind"] for e in out["entries"]][:3] == ["published", "recipients_updated", "published"]


def test_droits_illisibles_echec_ferme_sans_detail_reseau(world):
    idx, ledger = world
    ledger.registry.down = True
    with pytest.raises(ProblemError) as caught:
        view(world, ORG_A)
    assert caught.value.code == "CHAIN_UNREACHABLE" and "secret" not in str(caught.value.detail)


# ------------------------------------------------------------------ CA4 : index en retard, tâches en attente
def _task(ledger, op, state, tx_hash=None, action="withdraw", version=2):
    now = f"2026-12-11T00:00:{len(op):02d}Z"
    ledger.store.insert(Task(op, "0" * 64, action, "service:sharing", "0x" + "aa" * 20, state, tx_hash, None,
                             None, None, None, now, now), (PUB, version))


def test_index_en_retard_n_affiche_pas_une_operation_comme_confirmee(world):
    idx, ledger = world
    idx.checkpoint = 12
    _task(ledger, "op-pending", "submitted", tx(30))
    _task(ledger, "op-mined", "confirmed", tx(18))
    _task(ledger, "op-indexed", "confirmed", tx(12))  # déjà dans l'index : pas de doublon
    _task(ledger, "op-reverted", "reverted", tx(19), action="assess")
    out = view(world, ORG_A)
    assert out["index"] == {"degraded": False, "checkpoint": 12, "head": 20, "lag_blocks": 8, "up_to_date": False}
    assert {t["operation_id"]: t["state"] for t in out["tasks"]} == {
        "op-pending": "pending", "op-mined": "awaiting_index", "op-reverted": "reverted"}
    confirmed = {e["tx"]["tx_hash"] for e in out["entries"]}
    assert tx(30) not in confirmed and tx(18) not in confirmed and tx(19) not in confirmed


def test_index_degrade_signale(world):
    idx, _ = world
    idx.degraded = True
    assert view(world, ORG_A)["index"]["up_to_date"] is False


def test_index_illisible_ou_absent_refus(world, tmp_path):
    idx, ledger = world
    idx.broken = True
    with pytest.raises(ProblemError) as caught:
        view(world, ORG_A)
    assert caught.value.code == "CHAIN_UNREACHABLE"
    with pytest.raises(ProblemError) as caught:
        TimelineReader(ledger, None, ORG_A).timeline(PUB)
    assert caught.value.code == "CHAIN_UNREACHABLE"


def test_reference_inconnue(world):
    idx, ledger = world
    with pytest.raises(ProblemError) as caught:
        TimelineReader(ledger, idx, ORG_A).timeline("0x" + "ff" * 32)
    assert caught.value.code == "NOT_FOUND"
    idx.checkpoint = 10  # index en retard : on ne conclut pas à l'absence
    out = TimelineReader(ledger, idx, ORG_A).timeline("0x" + "ff" * 32)
    assert out["entries"] == [] and out["index"]["up_to_date"] is False


# ------------------------------------------------------------------ route et contrôle d'accès
@pytest.fixture
def client(tmp_path, monkeypatch, world):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    app = main.create_app()
    idx, ledger = world
    app.state.ledger, app.state.indexer = ledger, idx
    with TestClient(app) as c:
        app.state.ledger, app.state.indexer = ledger, idx
        yield c, gateway


def test_route_chronologie(client):
    c, gateway = client
    path = main.TIMELINE_PATH.format(publication_id=PUB)
    res = c.get(path, headers=gateway.headers(role="reader", service="blockchain"))
    assert res.status_code == 200 and res.json()["access"] == "producer"  # org du jeton, pas de la requête
    assert c.get(path).status_code == 401
    bad = c.get(main.TIMELINE_PATH.format(publication_id="0xABC"), headers=gateway.headers(role="reader",
                                                                                           service="blockchain"))
    assert bad.status_code == 422


def test_tache_de_publication_rattachee_a_sa_publication(tmp_path):
    store = TxStore(tmp_path / "tx.sqlite3")
    now = "2026-12-11T00:00:00Z"
    store.insert(Task("op-1", "0" * 64, "publish", "service:sharing", "0x" + "aa" * 20, "pending", None, None, None,
                      None, None, now, now), (PUB.upper().replace("0X", "0x"), 1))
    store.insert(Task("op-2", "1" * 64, "register_org", "service:admin", "0x" + "aa" * 20, "pending", None, None, None,
                      None, None, now, now))
    assert [(t.operation_id, v) for t, v in store.tasks_for(PUB)] == [("op-1", 1)]
