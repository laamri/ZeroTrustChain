"""ztc_chain : manifeste conforme au contrat, refus d'une chaîne ou d'un code incompatible (US-012).

Chaîne simulée (FakeW3) : ces tests couvrent la logique de décision. Le comportement sur un
vrai réseau Besu est prouvé par scripts/e2e_chain.py (Docs/evidence/US-012).
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from web3 import Web3

from ztc_chain import compat
from ztc_chain import manifest as mf

EXAMPLES = mf.schemas_dir().parent / "examples"
CODE_A = bytes.fromhex("6080604052" + "00" * 20 + "aa" * 20 + "ff")  # 20 octets d'immuable au milieu
GENESIS = "0x" + "11" * 32


def example() -> dict:
    return json.loads((EXAMPLES / "valid" / "deployment-manifest.json").read_text(encoding="utf-8"))


class FakeEth:
    def __init__(self, chain_id=20261, genesis=GENESIS, codes=None):
        self.chain_id = chain_id
        self._genesis = genesis
        self.codes = codes or {}

    def get_block(self, number):
        assert number == 0
        return {"hash": bytes.fromhex(self._genesis[2:])}

    def get_code(self, address):
        return self.codes.get(address.lower(), b"")


class FakeW3:
    def __init__(self, **kw):
        self.eth = FakeEth(**kw)


def deployed_manifest(codes: dict[str, bytes]) -> tuple[dict, FakeW3]:
    m = example()
    m["chain"] = {"chain_id": 20261, "genesis_hash": GENESIS}
    for entry in m["contracts"].values():
        entry["runtime_code_hash"] = compat.code_hash(codes[entry["address"].lower()])
    return m, FakeW3(codes=codes)


@pytest.fixture
def chain():
    m = example()
    codes = {e["address"].lower(): CODE_A + bytes([i]) for i, e in enumerate(m["contracts"].values())}
    return deployed_manifest(codes)


# ------------------------------------------------------------------ format
def test_exemple_du_contrat_valide():
    assert mf.validate(example())["manifest_format"] == mf.FORMAT


@pytest.mark.parametrize("champ", ["deployer_private_key", "password", "mnemonic"])
def test_champ_secret_refuse(champ):
    m = example()
    m[champ] = "x"
    with pytest.raises(mf.ManifestError):
        mf.validate(m)


def test_contrat_sans_adresse_refuse():
    m = example()
    del m["contracts"]["OrganizationRegistry"]["address"]
    with pytest.raises(mf.ManifestError):
        mf.validate(m)


def test_ecriture_atomique_refuse_un_manifeste_invalide(tmp_path):
    target = tmp_path / "core-manifest.json"
    bad = example()
    bad["status"] = "done"
    with pytest.raises(mf.ManifestError):
        mf.write_atomic(target, bad)
    assert not target.exists() and not list(tmp_path.iterdir())


def test_lecture_et_ecriture(tmp_path):
    target = tmp_path / "d" / "core-manifest.json"
    mf.write_atomic(target, example())
    assert mf.load(target) == example()


@pytest.mark.parametrize("contenu", ["", "{", "[]"])
def test_manifeste_illisible_refuse(tmp_path, contenu):
    p = tmp_path / "m.json"
    p.write_text(contenu, encoding="utf-8")
    with pytest.raises(mf.ManifestError):
        mf.load(p)


def test_manifeste_absent_refuse(tmp_path):
    with pytest.raises(mf.ManifestError, match="introuvable"):
        mf.load(tmp_path / "absent.json")


# ------------------------------------------------------------------ chaîne
def test_chaine_compatible(chain):
    m, w3 = chain
    assert compat.require_compatible(m, w3, expected_chain_id=20261).chain_id == 20261


def test_mauvais_chain_id_refuse(chain):
    m, w3 = chain
    w3.eth.chain_id = 1337
    with pytest.raises(compat.IncompatibleChainError, match="chain_id 1337"):
        compat.require_compatible(m, w3)


def test_chain_id_configure_different_refuse(chain):
    m, w3 = chain
    with pytest.raises(compat.IncompatibleChainError, match="configuré"):
        compat.require_compatible(m, w3, expected_chain_id=20262)


def test_chaine_reinitialisee_meme_chain_id_refusee(chain):
    m, w3 = chain
    w3.eth._genesis = "0x" + "22" * 32
    with pytest.raises(compat.IncompatibleChainError, match="genesis"):
        compat.require_compatible(m, w3)


def test_adresse_sans_code_refusee(chain):
    m, w3 = chain
    w3.eth.codes.pop(m["contracts"]["PublicationRegistry"]["address"].lower())
    with pytest.raises(compat.IncompatibleChainError, match="PublicationRegistry : aucun code"):
        compat.require_compatible(m, w3)


def test_code_different_refuse(chain):
    m, w3 = chain
    addr = m["contracts"]["OrganizationRegistry"]["address"].lower()
    w3.eth.codes[addr] = w3.eth.codes[addr] + b"\x00"
    with pytest.raises(compat.IncompatibleChainError, match="OrganizationRegistry : code"):
        compat.require_compatible(m, w3)


# ------------------------------------------------------------------ code compilé
def artifact(code: bytes) -> dict:
    return {"deployedBytecode": "0x" + code.hex(), "immutableReferences": {"7": [{"start": 5, "length": 20}]}}


def test_code_identique_hors_valeurs_immuables():
    onchain = bytearray(CODE_A)
    onchain[5:25] = bytes.fromhex("5B38Da6a701c568545dCfcB03FcB875f56beddC4".lower())
    assert compat.matches_artifact(bytes(onchain), artifact(CODE_A))


def test_code_modifie_hors_valeurs_immuables_refuse():
    onchain = bytearray(CODE_A)
    onchain[-1] ^= 1
    assert not compat.matches_artifact(bytes(onchain), artifact(CODE_A))


def test_longueur_differente_refusee():
    assert not compat.matches_artifact(CODE_A + b"\x00", artifact(CODE_A))


def test_code_hash_bytes_et_hex():
    assert compat.code_hash(CODE_A) == compat.code_hash("0x" + CODE_A.hex()) == compat.to_hex(Web3.keccak(CODE_A))
