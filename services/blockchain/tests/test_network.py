"""SCRUM-72 / US-062 : observation du réseau QBFT (nœud simulé, aucun Besu).

Valeurs relues telles quelles, échec fermé si le nœud est injoignable ou incohérent, validateurs `null`
(inconnus) si l'API QBFT n'est pas ouverte, bornes de `limit`, contrôle d'accès des routes.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from ztc_auth import ProblemError
from ztc_auth.testing import FakeGateway

from app import main
from app.ledger.adapter import Ledger
from app.ledger.network import NetworkReader
from app.ledger.store import TxStore

CHAIN_ID = 20261
VALIDATORS = ["0x" + c * 40 for c in "dcba"]
NOW = 1_765_000_100


class Eth:
    def __init__(self, node: "Node") -> None:
        self.node = node

    @property
    def chain_id(self):
        self.node.guard()
        return self.node.chain_id

    @property
    def gas_price(self):
        self.node.guard()
        return 0

    def get_block(self, number):
        self.node.guard()
        if number == "latest":
            number = self.node.head
        if self.node.garbage:
            return {"number": number, "hash": b"\x01" * 32, "timestamp": 1, "transactions": [], "miner": "nope"}
        return {"number": number, "hash": bytes([number % 256]) * 32, "timestamp": NOW - (self.node.head - number) * 2,
                "transactions": ["0x" + "ee" * 32] * (number % 3), "miner": VALIDATORS[number % 4]}


class Net:
    def __init__(self, node: "Node") -> None:
        self.node = node

    @property
    def peer_count(self):
        self.node.guard()
        return 3


class Manager:
    def __init__(self, node: "Node") -> None:
        self.node = node

    def request_blocking(self, method, params):
        self.node.guard()
        assert method == "qbft_getValidatorsByBlockNumber" and params == ["latest"]
        if not self.node.qbft_api:
            raise ValueError({"code": -32604, "message": "Method not enabled"})
        return list(VALIDATORS)


class Node:
    def __init__(self) -> None:
        self.chain_id = CHAIN_ID
        self.head = 120
        self.down = False
        self.garbage = False
        self.qbft_api = True
        self.eth, self.net, self.manager = Eth(self), Net(self), Manager(self)

    def guard(self):
        if self.down:
            raise ConnectionError("connexion refusée http://user:pass@node:8545")


class Index:
    def __init__(self, broken=False) -> None:
        self.broken = broken

    def status(self):
        if self.broken:
            raise OSError("disk")
        return {"checkpoint": 118, "events": 7, "pending_notifications": 0, "degraded": False, "last_error": None}


def make(tmp_path, *, indexer=None) -> tuple[NetworkReader, Node]:
    node = Node()
    ledger = Ledger(w3=node, manifest_file=tmp_path / "unused.json", expected_chain_id=CHAIN_ID,
                    store=TxStore(tmp_path / "ledger.sqlite3"), publisher=None, governance=None)
    ledger.manifest = {"contracts": {
        "PublicationRegistry": {"address": "0x" + "34" * 20, "abi": [], "mock": False, "block_number": 5},
        "OrganizationRegistry": {"address": "0x" + "12" * 20, "abi": [], "mock": False, "block_number": 3}}}
    return NetworkReader(ledger, indexer, clock=lambda: NOW + 1), node


def test_etat_du_reseau_relu_sur_le_noeud(tmp_path):
    reader, _ = make(tmp_path, indexer=Index())
    overview = reader.overview()
    assert overview == {
        "chain_id": CHAIN_ID, "consensus": "QBFT", "block_number": 120, "block_hash": "0x" + "78" * 32,
        "block_time": "2025-12-06T05:48:20Z", "block_age_seconds": 1, "validators": sorted(VALIDATORS),
        "peer_count": 3, "gas_price_wei": "0",
        "contracts": [
            {"name": "OrganizationRegistry", "address": "0x" + "12" * 20, "deployed_at_block": 3, "mock": False},
            {"name": "PublicationRegistry", "address": "0x" + "34" * 20, "deployed_at_block": 5, "mock": False}],
        "index": {"checkpoint": 118, "events": 7, "degraded": False}}


def test_api_qbft_fermee_validateurs_inconnus_et_non_inventes(tmp_path):
    reader, node = make(tmp_path)
    node.qbft_api = False
    overview = reader.overview()
    assert overview["validators"] is None
    assert overview["index"] is None  # aucun index sur cette instance : inconnu, pas « à jour »


def test_index_illisible_signale_degrade(tmp_path):
    reader, _ = make(tmp_path, indexer=Index(broken=True))
    assert reader.overview()["index"] == {"checkpoint": None, "events": None, "degraded": True}


@pytest.mark.parametrize("fault", ["down", "garbage", "chain"])
def test_noeud_injoignable_ou_incoherent_echec_ferme(tmp_path, fault):
    reader, node = make(tmp_path)
    if fault == "down":
        node.down = True
    elif fault == "garbage":
        node.garbage = True
    else:
        node.chain_id = 1  # autre chaîne : aucune valeur n'est présentée
    with pytest.raises(ProblemError) as caught:
        reader.overview()
    assert caught.value.code == "CHAIN_UNREACHABLE"
    assert "user:pass" not in str(caught.value.detail)


def test_derniers_blocs_du_plus_recent_au_plus_ancien(tmp_path):
    reader, _ = make(tmp_path)
    items = reader.blocks(3)
    assert [b["number"] for b in items] == [120, 119, 118]
    assert items[1] == {"number": 119, "hash": "0x" + "77" * 32, "timestamp": NOW - 2, "tx_count": 2,
                        "proposer": VALIDATORS[3], "time": "2025-12-06T05:48:18Z"}


def test_blocs_pres_de_l_origine_sans_numero_negatif(tmp_path):
    reader, node = make(tmp_path)
    node.head = 1
    assert [b["number"] for b in reader.blocks(20)] == [1, 0]


@pytest.mark.parametrize("limit", [0, 21, "5"])
def test_limite_hors_bornes_refusee(tmp_path, limit):
    reader, _ = make(tmp_path)
    with pytest.raises(ProblemError) as caught:
        reader.blocks(limit)
    assert caught.value.code == "VALIDATION_FAILED"


# ------------------------------------------------------------------ routes et contrôle d'accès
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"


@pytest.fixture
def client(tmp_path, monkeypatch):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    app = main.create_app()
    reader_ledger = make(tmp_path)[0].ledger
    app.state.ledger = reader_ledger
    with TestClient(app) as c:
        yield c, gateway


def test_routes_reseau_lisibles_par_un_lecteur(client):
    c, gateway = client
    headers = gateway.headers(role="reader", service="blockchain")
    res = c.get(main.NETWORK_PATH, headers=headers)
    assert res.status_code == 200 and res.json()["block_number"] == 120
    res = c.get(main.BLOCKS_PATH + "?limit=2", headers=headers)
    assert res.status_code == 200 and [b["number"] for b in res.json()["items"]] == [120, 119]


def test_routes_reseau_refusees_sans_jeton_et_limite_validee(client):
    c, gateway = client
    assert c.get(main.NETWORK_PATH).status_code == 401
    res = c.get(main.BLOCKS_PATH + "?limit=99", headers=gateway.headers(role="reader", service="blockchain"))
    assert res.status_code == 422
