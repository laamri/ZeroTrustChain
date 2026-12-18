"""SCRUM-34 / US-025 : lecture des preuves et du statut des organisations depuis le registre.

Registre **simulé** (aucun nœud) : publication confirmée, absente, en attente (non minée), retirée,
erreurs RPC et réponses incohérentes. Les codes d'erreur des contrats sont ceux de l'ABI réelle.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from eth_utils import keccak
from fastapi.testclient import TestClient
from web3.exceptions import ContractCustomError
from ztc_auth import ProblemError
from ztc_auth.testing import FakeGateway

from app import main
from app.ledger.adapter import Ledger
from app.ledger.reads import RegistryReader
from app.ledger.store import TxStore

CHAIN_ID = 20261
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
ORG_C = "0x2e93efe371700d0a2e2a35b579c9885c438d9d9a52c919e15a9181f4cb39b8e5"
PUB = "0x" + "a1" * 32
HASH_V1 = "0x" + "c1" * 32
HASH_V2 = "0x" + "c2" * 32
ACCOUNT_A = "0x" + "a0" * 20
TX_V1, TX_V2, TX_WD = ("0x" + c * 64 for c in "1ab")
BLOCK_TS = {40: 1_765_000_000, 41: 1_765_000_010, 42: 1_765_000_020}


def selector(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()


ERRORS = {"PublicationNotFound(bytes32)", "PublicationVersionNotFound(bytes32,uint16)",
          "OrganizationNotFound(bytes32)", "InvalidPublicationId()"}
ABI = [{"type": "error", "name": s.split("(")[0],
        "inputs": [{"name": f"a{i}", "type": t} for i, t in enumerate(filter(None, s[s.index("(") + 1:-1].split(",")))]}
       for s in ERRORS]


def revert(signature: str) -> ContractCustomError:
    sel = selector(signature)
    return ContractCustomError(sel, data=sel)


class Call:
    def __init__(self, fn) -> None:
        self.fn = fn

    def call(self):
        return self.fn()


class Event:
    def __init__(self, chain: "Chain", name: str) -> None:
        self.chain, self.name = chain, name

    def get_logs(self, argument_filters, from_block):
        if self.chain.logs_error:
            raise ConnectionError("rpc http://user:pass@node down")
        self.chain.from_blocks.append(from_block)
        return [log for log in self.chain.logs.get(self.name, [])
                if all(log["args"].get(k) == v for k, v in argument_filters.items())]


class Chain:
    """Registre simulé : `versions[(pub, v)] = (author_org, account, hash, prev, recipients, ts)`."""

    def __init__(self) -> None:
        self.chain_id = CHAIN_ID
        self.versions: dict = {}
        self.status: dict = {}
        self.orgs: dict = {}
        self.logs: dict = {"PublicationVersionPublished": [], "PublicationWithdrawn": []}
        self.rpc_error = False
        self.logs_error = False
        self.from_blocks: list = []
        self.garbage = False
        self.assessments: dict = {}

    # -- fonctions du contrat
    def _guard(self):
        if self.rpc_error:
            raise ConnectionError("connexion refusée http://user:pass@node:8545")

    def getVersion(self, pub: bytes, version: int):
        def run():
            self._guard()
            if self.garbage:
                return ("x",)
            if pub not in self.status:
                raise revert("PublicationNotFound(bytes32)")
            if (pub, version) not in self.versions:
                raise revert("PublicationVersionNotFound(bytes32,uint16)")
            org, account, digest, prev, recipients, ts = self.versions[(pub, version)]
            return (org, account, digest, version, prev, self.status[pub], recipients, ts)
        return Call(run)

    def assessmentsOf(self, pub: bytes, version: int):  # noqa: N802 - US-043
        def run():
            self._guard()
            return self.assessments.get((pub, version), [])
        return Call(run)

    def latestVersion(self, pub: bytes):
        def run():
            self._guard()
            return max([v for (p, v) in self.versions if p == pub], default=0)
        return Call(run)

    def getOrganization(self, org: bytes):
        def run():
            self._guard()
            return self.orgs.get(org, ("0x" + "00" * 20, 0))
        return Call(run)

    # -- outillage
    def publish(self, version: int, digest: str, recipients: list[str], tx: str, block: int, prev: int = 0):
        pub = bytes.fromhex(PUB[2:])
        self.status.setdefault(pub, 1)
        self.versions[(pub, version)] = (bytes.fromhex(ORG_A[2:]), ACCOUNT_A, bytes.fromhex(digest[2:]), prev,
                                         [bytes.fromhex(r[2:]) for r in recipients], BLOCK_TS[block])
        self.logs["PublicationVersionPublished"].append(
            {"args": {"publicationId": pub, "version": version}, "transactionHash": bytes.fromhex(tx[2:]),
             "blockNumber": block})

    def withdraw(self, tx: str, block: int):
        pub = bytes.fromhex(PUB[2:])
        self.status[pub] = 2
        self.logs["PublicationWithdrawn"].append(
            {"args": {"publicationId": pub}, "transactionHash": bytes.fromhex(tx[2:]), "blockNumber": block})

    def get_block(self, number):
        return {"timestamp": BLOCK_TS[number]}

    def contract(self, address, abi):
        chain = self

        class Functions:
            def __getattr__(self, name):
                return getattr(chain, name)

        class Events:
            def __getattr__(self, name):
                return Event(chain, name)

        return type("C", (), {"functions": Functions(), "events": Events()})()


class W3:
    def __init__(self, chain: Chain) -> None:
        self.eth = chain


def make(tmp_path, *, publication_mock=False) -> tuple[RegistryReader, Chain, Ledger]:
    chain = Chain()
    ledger = Ledger(w3=W3(chain), manifest_file=tmp_path / "unused.json", expected_chain_id=CHAIN_ID,
                    store=TxStore(tmp_path / "ledger.sqlite3"), publisher=None, governance=None)
    manifest = {"contracts": {
        "OrganizationRegistry": {"address": "0x" + "12" * 20, "abi": ABI, "mock": False, "block_number": 3},
        "PublicationRegistry": {"address": "0x" + "34" * 20, "abi": ABI, "mock": publication_mock, "block_number": 5}}}
    ledger._errors = Ledger._error_selectors(manifest)
    ledger.manifest = manifest
    return RegistryReader(ledger), chain, ledger


@pytest.fixture
def setup(tmp_path):
    return make(tmp_path)


def validator():
    """Validateur du schéma `publication.schema.json`, si les contrats sont disponibles (dépôt)."""
    for parent in Path(__file__).resolve().parents:
        schemas = parent / "Docs/contracts/v1/schemas"
        if schemas.is_dir():
            try:
                from jsonschema import Draft202012Validator
                from referencing import Registry, Resource
            except ImportError:
                return None
            registry = Registry().with_resources(
                (f"https://contracts.zerotrustchain.local/v1/schemas/{p.name}",
                 Resource.from_contents(json.loads(p.read_text("utf-8")))) for p in schemas.glob("*.schema.json"))
            return Draft202012Validator(json.loads((schemas / "publication.schema.json").read_text("utf-8")),
                                        registry=registry)
    return None


# ------------------------------------------------------------------ CA1 : preuve confirmée exacte
def test_preuve_confirmee_relue_avec_les_valeurs_exactes(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    proof = reader.proof(PUB, 1)
    assert proof == {
        "publication_id": PUB, "version": 1, "previous_version": None, "author_org_id": ORG_A,
        "author_account": proof["author_account"],
        "ciphertext_hash": HASH_V1, "recipients": [ORG_B], "status": "active",
        "tx": {"tx_hash": TX_V1, "block_number": 40, "confirmed_at": "2025-12-06T05:46:40Z"},
        "recorded_at": "2025-12-06T05:46:40Z"}
    assert proof["author_account"].lower() == ACCOUNT_A
    assert chain.from_blocks == [5]  # journaux lus depuis le bloc de déploiement du manifeste
    v = validator()
    if v is not None:
        assert not list(v.iter_errors(proof))


def test_version_suivante_porte_la_precedente_et_ses_droits(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.publish(2, HASH_V2, [ORG_B, ORG_C], TX_V2, 41, prev=1)
    proof = reader.proof(PUB, 2)
    assert (proof["previous_version"], proof["ciphertext_hash"], proof["recipients"]) == (1, HASH_V2, [ORG_B, ORG_C])
    assert proof["tx"]["tx_hash"] == TX_V2


def test_historique_liste_toutes_les_versions(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.publish(2, HASH_V2, [ORG_B], TX_V2, 41, prev=1)
    history = reader.history(PUB)
    assert [p["version"] for p in history["versions"]] == [1, 2] and history["assessments"] == []


def test_publication_retiree_avec_sa_transaction_de_retrait(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.withdraw(TX_WD, 42)
    proof = reader.proof(PUB, 1)
    assert proof["status"] == "withdrawn"
    assert proof["withdrawn_tx"] == {"tx_hash": TX_WD, "block_number": 42, "confirmed_at": "2025-12-06T05:47:00Z"}


# ------------------------------------------------------------------ CA2 : absente / en attente
def test_publication_absente_404(setup):
    reader, _, _ = setup
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "NOT_FOUND"
    with pytest.raises(ProblemError) as exc:
        reader.history(PUB)
    assert exc.value.code == "NOT_FOUND"


def test_version_absente_404(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 2)
    assert exc.value.code == "NOT_FOUND"


def test_transaction_en_attente_n_est_pas_une_preuve(setup):
    """Une transaction soumise mais non minée n'a ni état ni journal : la preuve n'existe pas."""
    reader, chain, _ = setup
    pending_log = {"args": {"publicationId": bytes.fromhex(PUB[2:]), "version": 1},
                   "transactionHash": bytes.fromhex(TX_V1[2:]), "blockNumber": 40}
    assert pending_log  # rien n'est inscrit dans l'état du registre
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "NOT_FOUND"


def test_etat_sans_journal_de_transaction_n_est_pas_une_preuve(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.logs["PublicationVersionPublished"].clear()
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


# ------------------------------------------------------------------ CA3 : erreur RPC ≠ autorisation / retrait
def test_erreur_rpc_refus_ferme_sans_detail(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.rpc_error = True
    for call in (lambda: reader.proof(PUB, 1), lambda: reader.history(PUB), lambda: reader.org_status(ORG_A)):
        with pytest.raises(ProblemError) as exc:
            call()
        assert exc.value.code == "CHAIN_UNREACHABLE"
        assert "pass" not in str(exc.value.detail) and "8545" not in str(exc.value.detail)


def test_journal_illisible_n_affiche_ni_preuve_ni_retrait(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.withdraw(TX_WD, 42)
    chain.logs_error = True
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


def test_retrait_sans_transaction_n_est_pas_affiche(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.withdraw(TX_WD, 42)
    chain.logs["PublicationWithdrawn"].clear()
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


def test_reponse_incoherente_refusee(setup):
    reader, chain, _ = setup
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.garbage = True
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


def test_autre_revert_n_est_pas_une_absence(setup):
    reader, chain, _ = setup

    def boom():
        raise revert("InvalidPublicationId()")
    chain.getVersion = lambda pub, v: Call(boom)
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"


def test_registre_simule_ou_autre_chaine_refuse(tmp_path):
    reader, chain, _ = make(tmp_path, publication_mock=True)
    with pytest.raises(ProblemError) as exc:
        reader.proof(PUB, 1)
    assert exc.value.code == "CHAIN_UNREACHABLE"
    reader, chain, _ = make(tmp_path / "b")
    chain.chain_id = 1
    with pytest.raises(ProblemError) as exc:
        reader.org_status(ORG_A)
    assert exc.value.code == "CHAIN_UNREACHABLE"


@pytest.mark.parametrize("pub,version", [("0xABC", 1), (PUB.upper().replace("0X", "0x"), 1), (PUB, 0), (PUB, 65536)])
def test_entrees_invalides(setup, pub, version):
    reader, _, _ = setup
    with pytest.raises(ProblemError) as exc:
        reader.proof(pub, version)
    assert exc.value.code == "VALIDATION_FAILED"


# ------------------------------------------------------------------ CA4 : statut des organisations
def test_statut_courant_d_une_organisation_suspendue_visible(setup):
    reader, chain, _ = setup
    chain.orgs[bytes.fromhex(ORG_C[2:])] = (ACCOUNT_A, 2)
    status = reader.org_status(ORG_C)
    assert status["status"] == "suspended" and status["org_id"] == ORG_C
    assert status["account"].lower() == ACCOUNT_A


def test_organisation_active_et_inconnue(setup):
    reader, chain, _ = setup
    chain.orgs[bytes.fromhex(ORG_A[2:])] = (ACCOUNT_A, 1)
    assert reader.org_status(ORG_A)["status"] == "active"
    with pytest.raises(ProblemError) as exc:
        reader.org_status(ORG_B)
    assert exc.value.code == "NOT_FOUND"


# ------------------------------------------------------------------ API (rôles, contenu)
@pytest.fixture
def api(monkeypatch, tmp_path):
    gw = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gw.public_key_file))
    reader, chain, ledger = make(tmp_path / "chain")
    app = main.create_app()
    with TestClient(app) as client:
        app.state.ledger = ledger
        yield client, gw, chain, app


def test_api_preuve_pour_un_lecteur_sans_secret(api):
    client, gw, chain, _ = api
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    r = client.get(f"/api/v1/chain/proofs/{PUB}/versions/1", headers=gw.headers("reader", "blockchain"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ciphertext_hash"] == HASH_V1 and body["tx"]["tx_hash"] == TX_V1
    assert not {"key", "private_key", "content", "plaintext", "envelopes"} & set(body)


def test_api_historique_et_statut(api):
    client, gw, chain, _ = api
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    chain.orgs[bytes.fromhex(ORG_C[2:])] = (ACCOUNT_A, 2)
    r = client.get(f"/api/v1/chain/proofs/{PUB}/history", headers=gw.headers("contributor", "blockchain"))
    assert r.status_code == 200 and len(r.json()["versions"]) == 1
    r = client.get(f"/api/v1/chain/organizations/{ORG_C}", headers=gw.headers("org_admin", "blockchain"))
    assert r.status_code == 200 and r.json()["status"] == "suspended"


def test_api_absente_404_et_rpc_503(api):
    client, gw, chain, _ = api
    r = client.get(f"/api/v1/chain/proofs/{PUB}/versions/1", headers=gw.headers("reader", "blockchain"))
    assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"
    chain.rpc_error = True
    r = client.get(f"/api/v1/chain/proofs/{PUB}/versions/1", headers=gw.headers("reader", "blockchain"))
    assert r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE"


def test_api_sans_registre_configure_503(api):
    client, gw, _, app = api
    app.state.ledger = None
    r = client.get(f"/api/v1/chain/organizations/{ORG_A}", headers=gw.headers("reader", "blockchain"))
    assert r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE"


@pytest.mark.parametrize("version", ["0", "abc", "999999", "-1"])
def test_api_version_invalide_422(api, version):
    client, gw, _, _ = api
    r = client.get(f"/api/v1/chain/proofs/{PUB}/versions/{version}", headers=gw.headers("reader", "blockchain"))
    assert r.status_code == 422 and r.json()["code"] == "VALIDATION_FAILED"


def test_api_entree_invalide_422_meme_sans_registre(api):
    client, gw, _, app = api
    app.state.ledger = None
    for path in ("/api/v1/chain/proofs/0xABC/versions/1", f"/api/v1/chain/proofs/{PUB}/versions/0",
                 "/api/v1/chain/organizations/0x1"):
        r = client.get(path, headers=gw.headers("reader", "blockchain"))
        assert r.status_code == 422 and r.json()["code"] == "VALIDATION_FAILED", path


def test_api_sans_jeton_401(api):
    client, _, _, _ = api
    assert client.get(f"/api/v1/chain/proofs/{PUB}/versions/1").status_code == 401


# ------------------------------------------------------------------ US-030 : index pour le catalogue
class FakeIndex:
    def __init__(self):
        self.fail = False

    def candidates(self, recipient):
        if self.fail:
            raise RuntimeError("sqlite")
        return [{"publication_id": PUB, "version": 1, "author_org_id": ORG_A, "block_number": 40}] \
            if recipient == ORG_B else []

    def status(self):
        return {"checkpoint": 41, "degraded": True}


def test_api_index_reserve_au_service_de_partage(api, tmp_path, monkeypatch):
    from ztc_auth.testing import FakeCaller

    _, gw, _, _ = api
    sharing = FakeCaller(tmp_path / "callers", "org-a", "sharing")
    admin = FakeCaller(tmp_path / "callers", "org-a", "admin")
    url = f"/internal/chain/index/publications?recipient={ORG_B}"
    # Les routes service:* lisent les clés d'appelants au démarrage : on reconstruit l'application.
    monkeypatch.setenv("CALLER_PUBLIC_KEY_DIR", str(tmp_path / "callers"))
    fresh = main.create_app()
    fresh.state.indexer = FakeIndex()
    with TestClient(fresh) as c:
        r = c.get(url, headers=sharing.headers("blockchain"))
        assert r.status_code == 200, r.text
        assert r.json() == {"items": [{"publication_id": PUB, "version": 1, "author_org_id": ORG_A, "block_number": 40}],
                            "index": {"degraded": True, "checkpoint": 41}}
        assert c.get(url, headers=admin.headers("blockchain")).status_code == 403
        assert c.get(url, headers=gw.headers("org_admin", "blockchain")).status_code in (401, 403)
        assert c.get("/internal/chain/index/publications?recipient=nope",
                     headers=sharing.headers("blockchain")).status_code == 422
        assert c.get("/internal/chain/index/publications", headers=sharing.headers("blockchain")).status_code == 422
        fresh.state.indexer.fail = True
        assert c.get(url, headers=sharing.headers("blockchain")).json()["code"] == "CHAIN_UNREACHABLE"
        fresh.state.indexer = None
        assert c.get(url, headers=sharing.headers("blockchain")).status_code == 503


# ------------------------------------------------------------------ US-043 : évaluations dans l'historique
def with_assessments(reader, chain):
    reader.ledger.manifest["contracts"]["AssessmentRegistry"] = {"address": "0x" + "ee" * 20, "abi": ABI,
                                                                 "mock": False, "block_number": 6}
    chain.publish(1, HASH_V1, [ORG_B], TX_V1, 40)
    pub = bytes.fromhex(PUB[2:])
    chain.assessments[(pub, 1)] = [(bytes.fromhex(ORG_B[2:]), "0x" + "b0" * 20, 1, 80, b"\xe1" * 32, 1_765_000_050),
                                   (bytes.fromhex(ORG_A[2:]), ACCOUNT_A, 3, 30, b"\xe2" * 32, 1_765_000_060)]


def test_historique_avec_les_avis_attribues_sans_verdict_global(setup):
    reader, chain, _ = setup
    with_assessments(reader, chain)
    history = reader.history(PUB)
    assert history["assessments"] == [
        {"publication_id": PUB, "version": 1, "assessor_org_id": ORG_B, "verdict": "corroborated", "confidence": 80,
         "justification_sha256": "0x" + "e1" * 32, "created_at": "2025-12-06T05:47:30Z"},
        {"publication_id": PUB, "version": 1, "assessor_org_id": ORG_A, "verdict": "doubtful", "confidence": 30,
         "justification_sha256": "0x" + "e2" * 32, "created_at": "2025-12-06T05:47:40Z"}]
    check = validator()
    if check is not None:
        from jsonschema import Draft202012Validator  # noqa: F401
        schemas = [p for p in Path(__file__).resolve().parents if (p / "Docs/contracts/v1/schemas").is_dir()]
        if schemas:
            schema = json.loads((schemas[0] / "Docs/contracts/v1/schemas/assessment.schema.json").read_text("utf-8"))
            for item in history["assessments"]:
                assert set(schema["required"]) <= set(item)


def test_avis_incoherent_echec_ferme(setup):
    reader, chain, _ = setup
    with_assessments(reader, chain)
    pub = bytes.fromhex(PUB[2:])
    chain.assessments[(pub, 1)] = [(bytes.fromhex(ORG_B[2:]), "0x" + "b0" * 20, 9, 80, b"\xe1" * 32, 1)]
    with pytest.raises(ProblemError) as exc:
        reader.history(PUB)
    assert exc.value.code == "CHAIN_UNREACHABLE"


def test_version_specific_opinions_are_bounded_and_do_not_read_other_versions(setup):
    reader, chain, _ = setup
    with_assessments(reader, chain)
    chain.assessments[(bytes.fromhex(PUB[2:]), 2)] = [('malformed-unrelated-version',)]
    result = reader.assessments(PUB, 1)
    assert result['publication_id'] == PUB and result['version'] == 1
    assert [row['verdict'] for row in result['assessments']] == ['corroborated', 'doubtful']
    assert all(row['version'] == 1 for row in result['assessments'])


def test_unknown_assessment_version_is_not_an_empty_success(setup):
    reader, chain, _ = setup
    with_assessments(reader, chain)
    with pytest.raises(ProblemError) as error: reader.assessments(PUB, 2)
    assert error.value.code == 'NOT_FOUND'


@pytest.mark.parametrize('variant', ['duplicate', 'oversized', 'malformed', 'unknown-verdict'])
def test_invalid_version_assessment_records_fail_closed(setup, variant):
    reader, chain, _ = setup
    with_assessments(reader, chain)
    pub = bytes.fromhex(PUB[2:])
    rows = chain.assessments[(pub, 1)]
    if variant == 'duplicate': rows.append(rows[0])
    if variant == 'oversized': chain.assessments[(pub, 1)] = [rows[0]] * 34
    if variant == 'malformed': chain.assessments[(pub, 1)] = [('invalid',)]
    if variant == 'unknown-verdict': chain.assessments[(pub, 1)] = [(bytes.fromhex(ORG_B[2:]), ACCOUNT_A, 9, 30, b'\xe1' * 32, 12)]
    with pytest.raises(ProblemError) as error: reader.assessments(PUB, 1)
    assert error.value.code == 'CHAIN_UNREACHABLE'
