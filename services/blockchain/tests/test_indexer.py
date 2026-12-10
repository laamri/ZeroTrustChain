"""SCRUM-38 / US-027 : index des événements confirmés, checkpoint, reprise et reconstruction."""
from __future__ import annotations

import json
import sqlite3

import pytest
from ztc_auth import ProblemError

from app.ledger import indexer as indexer_mod
from app.ledger.indexer import EventIndexer

PUB = bytes.fromhex("a1" * 32)
ORG_A = bytes.fromhex("67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc")
ORG_B = bytes.fromhex("8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4")
ABI_PUB = [{"type": "event", "name": "PublicationVersionPublished"}, {"type": "event", "name": "PublicationWithdrawn"},
           {"type": "function", "name": "getVersion"}]
ABI_ORG = [{"type": "event", "name": "OrganizationRegistered"}]


class Event:
    def __init__(self, chain, contract, name):
        self.chain, self.contract, self.name = chain, contract, name

    def get_logs(self, from_block, to_block):
        self.chain.calls.append((self.contract, self.name, from_block, to_block))
        if self.chain.fail_at is not None and from_block <= self.chain.fail_at <= to_block:
            raise ConnectionError("rpc http://user:pass@node:8545 down")
        return [dict(e) for e in self.chain.logs
                if e["_contract"] == self.contract and e["event"] == self.name and from_block <= e["blockNumber"] <= to_block]


class Chain:
    def __init__(self):
        self.logs: list[dict] = []
        self.block_number = 0
        self.chain_id = 20261
        self.calls: list = []
        self.fail_at: int | None = None
        self.down = False

    def add(self, contract, event, block, index, args, tx=None):
        tx = tx or bytes([block % 256, index % 256]) * 16
        self.logs.append({"_contract": contract, "event": event, "blockNumber": block, "logIndex": index,
                          "transactionHash": tx, "blockHash": bytes([block % 256]) * 32, "args": args})
        self.block_number = max(self.block_number, block)


class Eth:
    def __init__(self, chain):
        self.chain = chain

    @property
    def block_number(self):
        if self.chain.down:
            raise ConnectionError("rpc down")
        return self.chain.block_number


class FakeLedger:
    def __init__(self, chain, *, publication_mock=False):
        self.chain = chain
        self.w3 = type("W3", (), {"eth": Eth(chain)})()
        self.manifest = {"contracts": {
            "OrganizationRegistry": {"abi": ABI_ORG, "mock": False, "block_number": 2},
            "PublicationRegistry": {"abi": ABI_PUB, "mock": publication_mock, "block_number": 5}}}

    def ensure_ready(self):
        return self.manifest

    def _contract(self, name):
        chain = self.chain

        class Events:
            def __getattr__(self, event):
                return Event(chain, name, event)
        return type("C", (), {"events": Events()})()

    def _require_chain_id(self):
        if self.chain.down:
            raise ProblemError("CHAIN_UNREACHABLE")


def published(chain, block, index, version, recipients=(ORG_B,)):
    chain.add("PublicationRegistry", "PublicationVersionPublished", block, index,
              {"publicationId": PUB, "version": version, "authorOrgId": ORG_A, "ciphertextHash": bytes([version]) * 32,
               "recipients": list(recipients)})


@pytest.fixture
def chain():
    c = Chain()
    c.add("OrganizationRegistry", "OrganizationRegistered", 3, 0, {"orgId": ORG_A, "publisher": "0x" + "AB" * 20})
    published(c, 7, 0, 1)
    published(c, 12, 1, 2)
    c.add("PublicationRegistry", "PublicationWithdrawn", 15, 0, {"publicationId": PUB, "authorOrgId": ORG_A,
                                                                 "actor": "0x" + "ab" * 20})
    return c


def make(tmp_path, chain, **kw):
    return EventIndexer(FakeLedger(chain), tmp_path / "index.sqlite3", clock=lambda: 1000.0, **kw)


def refs(idx):
    return [(e["tx_hash"], e["log_index"], e["block_number"], e["contract"], e["event"], e["args"]) for e in idx.events()]


# ------------------------------------------------------------------ CA1 : une seule fois malgré relecture
def test_publication_confirmee_indexee_une_seule_fois(tmp_path, chain):
    idx = make(tmp_path, chain, batch_size=4)
    assert idx.catch_up() == 4
    assert idx.checkpoint() == 15
    # Relecture forcée du même bloc : checkpoint reculé artificiellement
    with sqlite3.connect(tmp_path / "index.sqlite3") as db:
        db.execute("UPDATE index_checkpoint SET last_block = 6")
    assert idx.catch_up() == 0
    assert [e["event"] for e in idx.events()].count("PublicationVersionPublished") == 2
    assert len(idx.pending_notifications()) == 2


def test_references_publiques_minimales(tmp_path, chain):
    idx = make(tmp_path, chain)
    idx.catch_up()
    event = next(e for e in idx.events() if e["event"] == "PublicationVersionPublished")
    assert event["args"]["publicationId"] == "0x" + "a1" * 32
    assert event["args"]["recipients"] == ["0x" + ORG_B.hex()]
    org = next(e for e in idx.events() if e["event"] == "OrganizationRegistered")
    assert org["args"]["publisher"] == "0x" + "ab" * 20  # adresses normalisées en minuscules


def test_depart_au_bloc_de_deploiement_le_plus_ancien(tmp_path, chain):
    idx = make(tmp_path, chain)
    idx.catch_up()
    assert min(c[2] for c in chain.calls) == 2


def test_bloc_de_depart_configure(tmp_path, chain):
    idx = make(tmp_path, chain, start_block=10)
    idx.catch_up()
    assert [e["block_number"] for e in idx.events()] == [12, 15]


def test_confirmations_attendues(tmp_path, chain):
    idx = make(tmp_path, chain, confirmations=5)
    idx.catch_up()
    assert idx.checkpoint() == 10 and [e["block_number"] for e in idx.events()] == [3, 7]


def test_contrat_simule_ignore(tmp_path, chain):
    idx = EventIndexer(FakeLedger(chain, publication_mock=True), tmp_path / "i.sqlite3")
    idx.catch_up()
    assert {e["contract"] for e in idx.events()} == {"OrganizationRegistry"}


# ------------------------------------------------------------------ CA2 : reprise sans trou ni doublon
def test_interruption_puis_redemarrage_rattrape_sans_trou(tmp_path, chain):
    idx = make(tmp_path, chain, batch_size=3)
    idx.catch_up(max_batches=2)               # interrompu après les blocs 2..7
    assert idx.checkpoint() == 7
    published(chain, 20, 0, 3)                # nouveaux événements pendant l'arrêt
    restarted = make(tmp_path, chain, batch_size=3)
    restarted.catch_up()
    assert restarted.checkpoint() == 20
    blocks = [e["block_number"] for e in restarted.events()]
    assert blocks == [3, 7, 12, 15, 20]
    assert [n["version"] for n in restarted.pending_notifications()] == [1, 2, 3]


def test_erreur_au_milieu_d_une_tranche_n_ecrit_rien_de_partiel(tmp_path, chain):
    idx = make(tmp_path, chain, batch_size=4)
    chain.fail_at = 12
    with pytest.raises(ProblemError):
        idx.catch_up()
    assert idx.checkpoint() == 9                       # tranches 2..5 et 6..9 écrites
    assert [e["block_number"] for e in idx.events()] == [3, 7]
    chain.fail_at = None
    idx.catch_up()
    assert [e["block_number"] for e in idx.events()] == [3, 7, 12, 15]


# ------------------------------------------------------------------ CA3 : reconstruction identique, sans secret
def test_reconstruction_produit_les_memes_references(tmp_path, chain):
    idx = make(tmp_path, chain, batch_size=2)
    idx.catch_up()
    before = refs(idx)
    idx.mark_delivered(idx.pending_notifications()[0]["tx_hash"], idx.pending_notifications()[0]["log_index"])
    idx.rebuild()
    assert refs(idx) == before
    assert len(idx.pending_notifications()) == 1  # pas de nouvelle notification pour une preuve déjà livrée


def test_aucun_secret_dans_l_index(tmp_path, chain):
    idx = make(tmp_path, chain)
    idx.catch_up()
    with pytest.raises(ProblemError):
        chain.down = True
        idx.catch_up()
    dump = (tmp_path / "index.sqlite3").read_bytes().lower()
    for forbidden in (b"pass", b"8545", b"private", b"plaintext", b"seed"):
        assert forbidden not in dump
    columns = {r[1] for r in sqlite3.connect(tmp_path / "index.sqlite3").execute("PRAGMA table_info(chain_events)")}
    assert columns == {"tx_hash", "log_index", "block_number", "block_hash", "contract", "event", "args_json"}


# ------------------------------------------------------------------ CA4 : erreur RPC
def test_erreur_rpc_conserve_le_checkpoint_et_signale_l_etat_degrade(tmp_path, chain):
    idx = make(tmp_path, chain)
    idx.catch_up()
    published(chain, 30, 0, 3)
    chain.fail_at = 30
    with pytest.raises(ProblemError) as exc:
        idx.catch_up()
    assert exc.value.code == "CHAIN_UNREACHABLE" and "pass" not in (exc.value.detail or "")
    status = idx.status()
    assert status["checkpoint"] == 15 and status["degraded"] and status["last_error"] == "CHAIN_UNREACHABLE"
    chain.fail_at = None
    idx.catch_up()
    assert idx.status()["degraded"] is False and idx.checkpoint() == 30


def test_noeud_injoignable_avant_lecture(tmp_path, chain):
    idx = make(tmp_path, chain)
    chain.down = True
    with pytest.raises(ProblemError):
        idx.catch_up()
    assert idx.checkpoint() is None and idx.status()["degraded"]


def test_journal_hors_tranche_refuse(tmp_path, chain):
    idx = make(tmp_path, chain, batch_size=3)
    original = Event.get_logs

    def lying(self, from_block, to_block):
        return [dict(e, blockNumber=to_block + 50) for e in original(self, from_block, to_block)]
    Event.get_logs = lying
    try:
        with pytest.raises(ProblemError):
            idx.catch_up()
    finally:
        Event.get_logs = original
    assert idx.events() == []


# ------------------------------------------------------------------ commandes
def test_commande_sans_registre(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("CHAIN_RPC_URL", raising=False)
    monkeypatch.delenv("CHAIN_MANIFEST_FILE", raising=False)
    assert indexer_mod.main(["status"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "CHAIN_UNREACHABLE"
    assert indexer_mod.main(["autre"]) == 2


def test_commande_rebuild_et_status(monkeypatch, tmp_path, chain, capsys):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr("app.ledger.build_ledger", lambda settings: FakeLedger(chain))
    assert indexer_mod.main(["rebuild"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["checkpoint"] == 15 and out["events"] == 4 and out["pending_notifications"] == 2


def test_configuration_invalide(monkeypatch):
    from app import config
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("INDEX_START_BLOCK", "-3")
    with pytest.raises(config.ConfigError):
        config.load_settings()


# ------------------------------------------------------------------ US-030 : candidats du catalogue
ORG_C = bytes.fromhex("cc" * 32)
PUB2 = bytes.fromhex("b2" * 32)


def with_recipient_updates(chain):
    ledger = FakeLedger(chain)
    ledger.manifest["contracts"]["PublicationRegistry"]["abi"] = ABI_PUB + [
        {"type": "event", "name": "PublicationRecipientsUpdated"}]
    return ledger


def test_candidats_pour_un_destinataire(tmp_path, chain):
    chain.add("PublicationRegistry", "PublicationVersionPublished", 21, 0,
              {"publicationId": PUB2, "version": 1, "authorOrgId": ORG_A, "ciphertextHash": b"\x09" * 32,
               "recipients": [ORG_C]})
    chain.add("PublicationRegistry", "PublicationRecipientsUpdated", 22, 0,
              {"publicationId": PUB2, "version": 1, "actor": "0x" + "ab" * 20, "previousRecipients": [ORG_C],
               "newRecipients": [ORG_C, ORG_B]})
    idx = EventIndexer(with_recipient_updates(chain), tmp_path / "index.sqlite3", clock=lambda: 1000.0)
    idx.catch_up()
    b = "0x" + ORG_B.hex()
    found = idx.candidates(b)
    # PUB2 v1 (B ajoutée par mise à jour des destinataires), puis PUB v2 et v1 : plus récentes d'abord.
    # PUB a été retirée : elle reste candidate, le statut courant se relit dans le registre.
    assert [(f["publication_id"], f["version"]) for f in found] == [
        ("0x" + PUB2.hex(), 1), ("0x" + PUB.hex(), 2), ("0x" + PUB.hex(), 1)]
    assert idx.candidates("0x" + ORG_C.hex())[0]["publication_id"] == "0x" + PUB2.hex()
    assert all(f["author_org_id"] == "0x" + ORG_A.hex() for f in found)
    assert set(found[0]) == {"publication_id", "version", "author_org_id", "block_number"}
    assert idx.candidates("0x" + "dd" * 32) == []
    assert idx.candidates(b, limit=1) == found[:1]
