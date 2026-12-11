"""US-013 : cycle transactionnel de l'adaptateur sur une chaîne **simulée** (aucun nœud requis).

La preuve sur Besu réel est scripts/e2e_ledger.py ; ces tests couvrent les cas difficiles à
provoquer sur un réseau réel (course entre soumissions, réception tardive, échec d'envoi).
"""
from __future__ import annotations

import json
import logging
import pickle
import threading
import time
import uuid

import pytest
import rlp
from eth_account import Account
from eth_utils import keccak
from fastapi.testclient import TestClient
from web3.exceptions import ContractCustomError, TransactionNotFound
from ztc_auth import Principal
from ztc_auth.testing import FakeCaller, FakeGateway

from app import config, main
from app.ledger import build_ledger
from app.ledger.adapter import Ledger
from app.ledger.keys import KeyFileError, LocalSigner
from app.ledger.store import TxStore

CHAIN_ID = 20261
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_X = "0x" + "11" * 32
REGISTRY = "0x" + "12" * 20  # adresse sans lettres : forme checksum triviale
ADMIN = Principal(user_id="service:admin", org_id=ORG_A, role="service:admin")
SHARING = Principal(user_id="service:sharing", org_id=ORG_A, role="service:sharing")
ALREADY = "OrganizationAlreadyRegistered(bytes32)"
SELECTOR = "0x" + keccak(text=ALREADY)[:4].hex()
ABI = [{"type": "error", "name": "OrganizationAlreadyRegistered",
        "inputs": [{"name": "orgId", "type": "bytes32"}]}]
NOT_AUTHOR = "NotPublicationAuthor(bytes32,address,address)"
NOT_AUTHOR_SELECTOR = "0x" + keccak(text=NOT_AUTHOR)[:4].hex()
PUB_ABI = [{"type": "error", "name": "NotPublicationAuthor",
            "inputs": [{"name": "p", "type": "bytes32"}, {"name": "e", "type": "address"}, {"name": "a", "type": "address"}]}]
PUB = "0x" + "ab" * 32
HASH_1 = "0x" + "c1" * 32
HASH_2 = "0x" + "c2" * 32


def op() -> str:
    return str(uuid.uuid4())


def register(account: str, org: str = ORG_X) -> dict:
    return {"action": "register_org", "org_id": org, "account": account}


def publish(version: int = 1, previous=None, publication: str = PUB, ciphertext: str = HASH_1) -> dict:
    return {"action": "publish", "publication_id": publication, "version": version, "previous_version": previous,
            "ciphertext_hash": ciphertext, "recipients": [ORG_X]}


# --------------------------------------------------------------------------- chaîne simulée
class FakeTxCall:
    def __init__(self, chain: "FakeChain", fn: str, args: tuple) -> None:
        self.chain, self.fn, self.args = chain, fn, args

    def estimate_gas(self, params):
        time.sleep(0.005)  # élargit la fenêtre de course entre soumissions concurrentes
        if self.chain.estimate_revert:
            raise ContractCustomError(self.chain.estimate_revert, data=self.chain.estimate_revert)
        return 60_000

    def build_transaction(self, params):
        data = "0x" + keccak(text=self.fn)[:4].hex() + keccak(text=repr(self.args)).hex()
        self.chain.functions_by_data[data] = (self.fn, self.args)
        return {**params, "to": REGISTRY, "data": data, "value": 0}


class FakeView:
    def __init__(self, value) -> None:
        self.value = value

    def call(self):
        return self.value


class FakeFunctions:
    def __init__(self, chain: "FakeChain") -> None:
        self.chain = chain

    def governance(self):
        return FakeView(self.chain.governance)

    def isMember(self, account):  # noqa: N802 - US-063 : ConsortiumGovernance
        if self.chain.members is None:
            raise ConnectionError("rpc http://user:pass@node down")
        return FakeView(account in self.chain.members)

    def latestVersion(self, publication_id):  # noqa: N802 - nom de la fonction du contrat
        return FakeView(self.chain.latest.get(publication_id, 0))

    def __getattr__(self, name):
        return lambda *args: FakeTxCall(self.chain, name, args)


class FakeContract:
    def __init__(self, chain: "FakeChain") -> None:
        self.functions = FakeFunctions(chain)


class FakeChain:
    """Nœud simulé : le nonce « pending » du nœud est volontairement en retard sur les envois
    (cas réel entre deux blocs), ce qui ferait réutiliser un nonce sans verrou ni suivi local."""

    def __init__(self, governance: str) -> None:
        self.chain_id = CHAIN_ID
        self.gas_price = 0
        self.governance = governance
        self.members: set | None = set()  # US-063 : membres de ConsortiumGovernance
        self.estimate_revert: str | None = None
        self.sent: list[dict] = []
        self.receipts: dict[str, dict] = {}
        self.fail_send = False
        self.latest: dict[str, int] = {}
        self.functions_by_data: dict[str, tuple] = {}
        self.lock = threading.Lock()

    def contract(self, address, abi):
        return FakeContract(self)

    def get_transaction_count(self, address, block):
        return 0  # en retard : aucune transaction encore minée

    def send_raw_transaction(self, raw: bytes):
        if self.fail_send:
            raise ValueError("nonce too low: raw=0xdeadbeef rpc=http://user:pass@node")
        fields = rlp.decode(raw)
        fn, args = self.functions_by_data.get("0x" + fields[5].hex(), (None, ()))
        with self.lock:
            self.sent.append({"nonce": int.from_bytes(fields[0], "big") if fields[0] else 0,
                              "from": Account.recover_transaction(raw), "raw": raw,
                              "hash": "0x" + keccak(raw).hex(), "fn": fn, "args": args})
        return keccak(raw)

    def mine(self, tx_hash: str, status: int, block: int = 7) -> None:
        self.receipts[tx_hash] = {"blockNumber": block, "status": status}

    def get_transaction_receipt(self, tx_hash):
        if tx_hash not in self.receipts:
            raise TransactionNotFound("absent")
        return self.receipts[tx_hash]

    def get_block(self, number):
        return {"timestamp": 1_764_900_000}

    def get_transaction(self, tx_hash):
        return {"from": self.governance, "to": REGISTRY, "input": "0x"}

    def call(self, tx, block):
        raise ContractCustomError(SELECTOR, data=SELECTOR)


class FakeW3:
    def __init__(self, chain: FakeChain) -> None:
        self.eth = chain


# --------------------------------------------------------------------------- fixtures
@pytest.fixture
def keys(tmp_path):
    out = {}
    for name in ("governance", "publisher"):
        account = Account.create()
        path = tmp_path / "keys" / f"{name}.hex"
        path.parent.mkdir(exist_ok=True)
        path.write_text(account.key.hex())
        path.chmod(0o600)
        out[name] = (path, account)
    return out


def make_ledger(tmp_path, keys, *, governance=True, publisher=True, publication_mock=False):
    gov = LocalSigner(keys["governance"][0], "gouvernance") if governance else None
    pub = LocalSigner(keys["publisher"][0], "transaction") if publisher else None
    chain = FakeChain(keys["governance"][1].address)
    ledger = Ledger(w3=FakeW3(chain), manifest_file=tmp_path / "unused.json", expected_chain_id=CHAIN_ID,
                    store=TxStore(tmp_path / "ledger.sqlite3"), publisher=pub, governance=gov)
    manifest = {"contracts": {
        "OrganizationRegistry": {"address": REGISTRY, "abi": ABI, "mock": False},
        "PublicationRegistry": {"address": "0x" + "cd" * 20, "abi": PUB_ABI, "mock": publication_mock}}}
    ledger._errors = Ledger._error_selectors(manifest)
    ledger.manifest = manifest  # compatibilité de la chaîne : couverte par ztc_chain et l'e2e Besu
    return ledger, chain


def secrets_of(keys) -> list[str]:
    return [acct.key.hex().removeprefix("0x") for _, acct in keys.values()]


# --------------------------------------------------------------------------- CA1 : signature locale, auteur
def test_commande_signee_localement_et_confirmee_avec_l_adresse_du_compte(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    account = keys["publisher"][1].address
    task = ledger.submit(op(), register(account), ADMIN)
    assert task.state == "submitted" and task.tx_hash
    sent = chain.sent[0]
    # Preuve de signature locale : la transaction brute reçue par le nœud est déjà signée,
    # et la signature désigne le compte configuré (aucun eth_sendTransaction / clé côté nœud).
    assert sent["from"] == keys["governance"][1].address == task.signer
    assert sent["hash"] == task.tx_hash
    chain.mine(task.tx_hash, status=1)
    done = ledger.get(task.operation_id).public()
    assert done["state"] == "confirmed" and done["block_number"] == 7 and done["confirmed_at"].endswith("Z")


def test_signature_du_compte_de_publication_designe_a(keys):
    signer = LocalSigner(keys["publisher"][0], "transaction")
    tx = {"to": REGISTRY, "data": "0x", "value": 0, "nonce": 0, "gas": 21_000, "gasPrice": 0, "chainId": CHAIN_ID}
    assert Account.recover_transaction(signer.sign(tx).raw_transaction) == keys["publisher"][1].address


# --------------------------------------------------------------------------- CA2 : nonces
def test_soumissions_concurrentes_n_utilisent_jamais_le_meme_nonce(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    results, errors = [], []

    def worker(i):
        try:
            results.append(ledger.submit(op(), register("0x" + f"{i + 1:040x}", "0x" + f"{i + 1:064x}"), ADMIN))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    nonces = sorted(s["nonce"] for s in chain.sent)
    assert nonces == list(range(12)), nonces
    assert sorted(t.nonce for t in results) == nonces


def test_echec_d_envoi_libere_le_nonce_sans_fuite(tmp_path, keys, caplog):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.fail_send = True
    with caplog.at_level(logging.DEBUG):
        task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert task.state == "failed" and task.tx_hash  # hash calculé localement : état vérifiable
    body = json.dumps(task.public())
    assert "user:pass" not in body and "deadbeef" not in body and "user:pass" not in caplog.text
    chain.fail_send = False
    nxt = ledger.submit(op(), register(keys["publisher"][1].address, "0x" + "22" * 32), ADMIN)
    assert nxt.nonce == 0  # le nonce non consommé est réutilisé, pas sauté


# --------------------------------------------------------------------------- CA3 : jamais confirmée à tort
def test_transaction_en_attente_n_est_jamais_confirmee(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    for _ in range(3):
        public = ledger.get(task.operation_id).public()
        assert public["state"] == "submitted" and "confirmed_at" not in public and "block_number" not in public
    assert ledger.poll_once() == 1


def test_transaction_revertee_n_est_jamais_confirmee(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    chain.mine(task.tx_hash, status=0, block=9)
    public = ledger.get(task.operation_id).public()
    assert public["state"] == "reverted" and public["block_number"] == 9
    assert "confirmed_at" not in public
    assert public["revert_reason"] == "revert : OrganizationAlreadyRegistered"
    assert ledger.poll_once() == 0  # état final : plus suivi


def test_revert_a_la_simulation_rien_n_est_envoye(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.estimate_revert = SELECTOR
    task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert task.state == "failed" and task.tx_hash is None and not chain.sent
    assert task.public()["revert_reason"] == "revert : OrganizationAlreadyRegistered"


def test_raison_inconnue_assainie(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.estimate_revert = "0x12345678" + "ff" * 40
    task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert task.revert_reason == "revert : transaction refusée par le contrat"


# --------------------------------------------------------------------------- CA4 : refus avant envoi
def test_sans_cle_de_gouvernance_refus_avant_envoi(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys, governance=False)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_mauvais_chain_id_refus_avant_envoi(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    chain.chain_id = 1337
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "CHAIN_UNREACHABLE" and not chain.sent
    assert ledger.store.open_tasks() == []


def test_compte_qui_n_est_pas_la_gouvernance_refuse(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    chain.governance = "0x" + "99" * 20
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_appelant_non_habilite_pour_la_gouvernance(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), SHARING)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


# --------------------------------------------------------------------------- publications (US-011 livré)
def test_publication_v1_signee_par_le_compte_de_publication(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    task = ledger.submit(op(), publish(), SHARING)
    sent = chain.sent[0]
    assert task.state == "submitted" and sent["fn"] == "publishV1"
    assert sent["args"] == (PUB, HASH_1, [ORG_X])
    # Signature locale par le compte de publication de l'organisation, jamais par la gouvernance.
    assert sent["from"] == keys["publisher"][1].address == task.signer != keys["governance"][1].address
    chain.mine(task.tx_hash, status=1)
    assert ledger.get(task.operation_id).public()["state"] == "confirmed"


def test_version_suivante_utilise_publish_next_version(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    ledger.submit(op(), publish(2, 1, ciphertext=HASH_2), SHARING)
    assert chain.sent[0]["fn"] == "publishNextVersion" and chain.sent[0]["args"] == (PUB, 1, HASH_2, [ORG_X])


@pytest.mark.parametrize("version,previous", [(1, 0), (1, 1), (2, None), (3, 1), (2, 2)])
def test_versions_incoherentes_refusees_avant_envoi(tmp_path, keys, version, previous):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), publish(version, previous), SHARING)
    assert exc.value.code == "VALIDATION_FAILED" and not chain.sent and ledger.store.open_tasks() == []


def test_retrait_de_la_derniere_version(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.latest[PUB] = 2
    task = ledger.submit(op(), {"action": "withdraw", "publication_id": PUB, "version": 2}, SHARING)
    assert task.state == "submitted" and chain.sent[0]["fn"] == "withdrawPublication"
    assert chain.sent[0]["args"] == (PUB,) and chain.sent[0]["from"] == keys["publisher"][1].address


def test_retrait_d_une_ancienne_version_refuse_avant_envoi(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    chain.latest[PUB] = 3
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), {"action": "withdraw", "publication_id": PUB, "version": 1}, SHARING)
    assert exc.value.code == "CONFLICT" and "3" in exc.value.detail and not chain.sent


def test_retrait_d_une_publication_inconnue_echoue_a_la_simulation(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.estimate_revert = "0x12345678"
    task = ledger.submit(op(), {"action": "withdraw", "publication_id": PUB, "version": 1}, SHARING)
    assert task.state == "failed" and task.tx_hash is None and not chain.sent


def test_evaluation_refusee_avant_envoi(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    body = {"action": "assess", "publication_id": PUB, "version": 1, "verdict": "corroborated", "confidence": 80,
            "justification_sha256": HASH_1}
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), body, SHARING)
    assert exc.value.code == "CHAIN_UNREACHABLE" and "évaluation" in exc.value.detail
    assert not chain.sent and ledger.store.open_tasks() == []


def test_publication_sans_cle_de_publication_refusee(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys, publisher=False)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), publish(), SHARING)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_publication_demandee_par_l_administration_refusee(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), publish(), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_publication_mauvais_chain_id_refusee(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    chain.chain_id = 1337
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), publish(), SHARING)
    assert exc.value.code == "CHAIN_UNREACHABLE" and not chain.sent


def test_manifeste_avec_substitut_de_test_refuse(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys, publication_mock=True)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), publish(), SHARING)
    assert exc.value.code == "CHAIN_UNREACHABLE" and "substitut" in exc.value.detail and not chain.sent


def test_publications_concurrentes_nonces_distincts(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    errors = []

    def worker(i):
        try:
            ledger.submit(op(), publish(publication="0x" + f"{i + 1:064x}"), SHARING)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert sorted(s["nonce"] for s in chain.sent) == list(range(10))
    assert {s["from"] for s in chain.sent} == {keys["publisher"][1].address}


def test_gouvernance_et_publication_ont_des_nonces_independants(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    ledger.submit(op(), publish(), SHARING)
    by_account = {(s["from"], s["nonce"]) for s in chain.sent}
    assert by_account == {(keys["governance"][1].address, 0), (keys["publisher"][1].address, 0)}


def test_publication_revertee_jamais_confirmee(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.call = lambda tx, block: (_ for _ in ()).throw(ContractCustomError(NOT_AUTHOR_SELECTOR, data=NOT_AUTHOR_SELECTOR))
    task = ledger.submit(op(), publish(2, 1), SHARING)
    chain.mine(task.tx_hash, status=0, block=11)
    public = ledger.get(task.operation_id).public()
    assert public["state"] == "reverted" and "confirmed_at" not in public
    assert public["revert_reason"] == "revert : NotPublicationAuthor"


def test_publication_cle_jamais_exposee(tmp_path, keys, caplog):
    with caplog.at_level(logging.DEBUG):
        ledger, chain = make_ledger(tmp_path, keys)
        task = ledger.submit(op(), publish(), SHARING)
        chain.mine(task.tx_hash, status=1)
        public = ledger.get(task.operation_id).public()
    exposed = caplog.text + json.dumps(public) + repr(ledger.signers["publisher"])
    exposed += (tmp_path / "ledger.sqlite3").read_bytes().decode("latin-1")
    for secret in secrets_of(keys):
        assert secret not in exposed.lower()


@pytest.mark.parametrize("body", [
    {"action": "register_org", "org_id": ORG_X},                                   # account manquant
    {"action": "register_org", "org_id": "0x12", "account": "0x" + "ab" * 20},     # org_id invalide
    {"action": "suspend_org", "org_id": ORG_X, "extra": 1},                        # champ inconnu
    {"action": "mint", "org_id": ORG_X},                                           # action inconnue
])
def test_commande_invalide_refusee(tmp_path, keys, body):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), body, ADMIN)
    assert exc.value.code == "VALIDATION_FAILED" and not chain.sent


# --------------------------------------------------------------------------- idempotence
def test_reprise_idempotente_et_conflit(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    operation_id, body = op(), register(keys["publisher"][1].address)
    first = ledger.submit(operation_id, body, ADMIN)
    again = ledger.submit(operation_id, dict(reversed(list(body.items()))), ADMIN)
    assert again.tx_hash == first.tx_hash and len(chain.sent) == 1
    with pytest.raises(ProblemError) as exc:
        ledger.submit(operation_id, {**body, "org_id": "0x" + "33" * 32}, ADMIN)
    assert exc.value.code == "IDEMPOTENCY_CONFLICT" and len(chain.sent) == 1


# --------------------------------------------------------------------------- clés : aucune fuite
def test_cle_jamais_exposee(tmp_path, keys, caplog):
    with caplog.at_level(logging.DEBUG):
        ledger, chain = make_ledger(tmp_path, keys)
        task = ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
        chain.mine(task.tx_hash, status=1)
        public = ledger.get(task.operation_id).public()
    signer = ledger.signers["governance"]
    exposed = caplog.text + json.dumps(public) + repr(signer) + str(signer)
    exposed += (tmp_path / "ledger.sqlite3").read_bytes().hex() + (tmp_path / "ledger.sqlite3").read_bytes().decode("latin-1")
    for secret in secrets_of(keys):
        assert secret not in exposed.lower()
    with pytest.raises(TypeError):
        pickle.dumps(signer)
    assert not hasattr(signer, "__dict__")


@pytest.mark.parametrize("content", ["pas-une-cle", "0x" + "zz" * 32, "ab" * 31])
def test_cle_invalide_message_sans_contenu(tmp_path, content):
    path = tmp_path / "k.hex"
    path.write_text(content)
    path.chmod(0o600)
    with pytest.raises(KeyFileError) as exc:
        LocalSigner(path, "transaction")
    assert content not in str(exc.value)


def test_cle_configuree_absente_le_service_refuse_de_demarrer(monkeypatch, tmp_path):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CHAIN_RPC_URL", "http://127.0.0.1:8545")
    monkeypatch.setenv("CHAIN_MANIFEST_FILE", str(tmp_path / "core-manifest.json"))
    monkeypatch.setenv("GOVERNANCE_KEY_FILE", str(tmp_path / "absente.hex"))
    with pytest.raises(config.ConfigError) as exc:
        build_ledger(config.load_settings())
    assert "absente ou illisible" in str(exc.value)


@pytest.mark.parametrize("rpc", ["ftp://node:8545", "http://user:secret@node:8545", "http://node:8545/x?k=v"])
def test_url_rpc_avec_identifiants_refusee(monkeypatch, rpc):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("CHAIN_RPC_URL", rpc)
    with pytest.raises(config.ConfigError) as exc:
        config.load_settings()
    assert "secret" not in str(exc.value)


# --------------------------------------------------------------------------- interface HTTP authentifiée
@pytest.fixture
def http(monkeypatch, tmp_path, keys):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    gw = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gw.public_key_file))
    monkeypatch.setenv("CALLER_PUBLIC_KEY_DIR", str(tmp_path / "callers"))
    admin = FakeCaller(tmp_path / "callers", "org-a", "admin")
    sharing = FakeCaller(tmp_path / "callers", "org-a", "sharing")
    cti = FakeCaller(tmp_path / "callers", "org-a", "cti")  # clé déposée mais appelant non autorisé
    app = main.create_app()
    ledger, chain = make_ledger(tmp_path, keys)
    app.state.ledger = ledger
    with TestClient(app) as client:
        yield client, chain, {"admin": admin, "sharing": sharing, "cti": cti, "gw": gw}


def post(client, headers, body, key=None):
    return client.post(main.TX_PATH, json=body, headers={**headers, "Idempotency-Key": key or op()})


def test_http_admin_soumet_puis_suit(http, keys):
    client, chain, who = http
    r = post(client, who["admin"].headers("blockchain"), register(keys["publisher"][1].address))
    assert r.status_code == 202 and r.json()["state"] == "submitted", r.text
    task = r.json()
    chain.mine(task["tx_hash"], status=1)
    g = client.get(f"{main.TX_PATH}/{task['operation_id']}", headers=who["admin"].headers("blockchain"))
    assert g.status_code == 200 and g.json()["state"] == "confirmed"
    assert set(g.json()) <= {"operation_id", "state", "tx_hash", "block_number", "confirmed_at", "revert_reason"}


def test_http_refus_sans_jeton_ou_appelant_inconnu(http, keys):
    client, chain, who = http
    body = register(keys["publisher"][1].address)
    assert post(client, {}, body).status_code == 401
    assert post(client, who["cti"].headers("blockchain"), body).status_code == 401
    assert post(client, who["gw"].headers("org_admin", "blockchain"), body).status_code == 401
    forged = who["admin"].raw_token("blockchain", key=who["sharing"].key)
    assert post(client, {"Authorization": f"Bearer {forged}"}, body).status_code == 401
    assert not chain.sent


def test_http_partage_publie(http, keys):
    client, chain, who = http
    r = post(client, who["sharing"].headers("blockchain"), publish())
    assert r.status_code == 202 and r.json()["state"] == "submitted", r.text
    assert chain.sent[0]["fn"] == "publishV1" and chain.sent[0]["from"] == keys["publisher"][1].address


def test_http_publication_incoherente_422(http, keys):
    client, chain, who = http
    r = post(client, who["sharing"].headers("blockchain"), publish(2, None))
    assert r.status_code == 422 and r.json()["code"] == "VALIDATION_FAILED" and not chain.sent


def test_http_appelant_autorise_mais_non_habilite(http, keys):
    client, chain, who = http
    r = post(client, who["sharing"].headers("blockchain"), register(keys["publisher"][1].address))
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN" and not chain.sent


def test_http_cle_d_idempotence_obligatoire(http, keys):
    client, chain, who = http
    r = client.post(main.TX_PATH, json=register(keys["publisher"][1].address), headers=who["admin"].headers("blockchain"))
    assert r.status_code == 422
    assert post(client, who["admin"].headers("blockchain"), register(keys["publisher"][1].address),
                key="pas-un-uuid").status_code == 422
    assert not chain.sent


def test_http_conflit_et_inconnu(http, keys):
    client, chain, who = http
    key = op()
    h = who["admin"].headers("blockchain")
    assert post(client, h, register(keys["publisher"][1].address), key).status_code == 202
    r = post(client, who["admin"].headers("blockchain"), register(keys["publisher"][1].address, "0x" + "44" * 32), key)
    assert r.status_code == 409 and r.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert client.get(f"{main.TX_PATH}/{op()}", headers=who["admin"].headers("blockchain")).status_code == 404


def test_http_sans_adaptateur_configure(monkeypatch, tmp_path):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CALLER_PUBLIC_KEY_DIR", str(tmp_path / "callers"))
    admin = FakeCaller(tmp_path / "callers", "org-a", "admin")
    with TestClient(main.create_app()) as client:
        r = post(client, admin.headers("blockchain"), register("0x" + "ab" * 20))
    assert r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE"


# --------------------------------------------------------------------------- US-063 : vote multi-signatures
CONSORTIUM = "0x" + "77" * 20


def consortium_ledger(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    chain.governance = CONSORTIUM  # le registre est gouverné par le contrat du consortium
    ledger.manifest["contracts"]["ConsortiumGovernance"] = {"address": CONSORTIUM, "abi": [], "mock": False}
    return ledger, chain


def test_membre_du_consortium_vote_par_support(tmp_path, keys):
    ledger, chain = consortium_ledger(tmp_path, keys)
    chain.members = {keys["governance"][1].address}
    account = keys["publisher"][1].address
    task = ledger.submit(op(), register(account), ADMIN)
    assert task.state == "submitted"
    sent = chain.sent[0]
    assert sent["from"] == keys["governance"][1].address
    assert sent["fn"] == "support" and sent["args"] == (1, ORG_X, account)


def test_suspension_par_vote_sans_compte(tmp_path, keys):
    ledger, chain = consortium_ledger(tmp_path, keys)
    chain.members = {keys["governance"][1].address}
    ledger.submit(op(), {"action": "suspend_org", "org_id": ORG_X}, ADMIN)
    assert chain.sent[0]["fn"] == "support" and chain.sent[0]["args"] == (2, ORG_X, "0x" + "00" * 20)


def test_non_membre_du_consortium_refuse_sans_envoi(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = consortium_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_gouvernance_inconnue_du_manifeste_refusee(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = consortium_ledger(tmp_path, keys)
    chain.members = {keys["governance"][1].address}
    del ledger.manifest["contracts"]["ConsortiumGovernance"]  # contrat de gouvernance non déployé par le socle
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_appartenance_illisible_echec_ferme(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = consortium_ledger(tmp_path, keys)
    chain.members = None
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), register(keys["publisher"][1].address), ADMIN)
    assert exc.value.code == "CHAIN_UNREACHABLE" and "user:pass" not in str(exc.value.detail) and not chain.sent


# --------------------------------------------------------------------------- US-043 : évaluations
def assess(verdict="corroborated", confidence=80) -> dict:
    return {"action": "assess", "publication_id": PUB, "version": 1, "verdict": verdict, "confidence": confidence,
            "justification_sha256": HASH_2}


def test_evaluation_signee_par_le_compte_de_publication(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    ledger.manifest["contracts"]["AssessmentRegistry"] = {"address": "0x" + "ee" * 20, "abi": [], "mock": False}
    task = ledger.submit(op(), assess("false_positive", 65), SHARING)
    assert task.state == "submitted"
    sent = chain.sent[0]
    assert sent["from"] == keys["publisher"][1].address  # évaluateur = msg.sender, jamais un champ du corps
    assert sent["fn"] == "submitAssessment" and sent["args"] == (PUB, 1, 4, 65, HASH_2)


@pytest.mark.parametrize("body", [assess(verdict="vrai"), assess(confidence=101), assess(confidence=-1)])
def test_evaluation_hors_bornes_refusee_avant_envoi(tmp_path, keys, body):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    ledger.manifest["contracts"]["AssessmentRegistry"] = {"address": "0x" + "ee" * 20, "abi": [], "mock": False}
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), body, SHARING)
    assert exc.value.code == "VALIDATION_FAILED" and not chain.sent


def test_evaluation_reservee_au_service_de_partage(tmp_path, keys):
    from ztc_auth import ProblemError

    ledger, chain = make_ledger(tmp_path, keys)
    ledger.manifest["contracts"]["AssessmentRegistry"] = {"address": "0x" + "ee" * 20, "abi": [], "mock": False}
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), assess(), ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


def test_commande_de_publication_rattachee_a_sa_publication(tmp_path, keys):
    """US-041 : la chronologie retrouve les opérations en cours de cette publication (références publiques)."""
    ledger, _ = make_ledger(tmp_path, keys)
    task = ledger.submit(op(), publish(), SHARING)
    assert [(t.operation_id, v) for t, v in ledger.store.tasks_for(PUB)] == [(task.operation_id, 1)]
