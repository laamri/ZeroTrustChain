"""Refus de deploy-core sans nœud (SCRUM-22 / US-012) : substitut de test, manifeste d'un ancien
environnement, ancienne option --allow-mock. La preuve sur Besu réel est scripts/e2e_deploy_core.py.

    python -m pytest -q tools/chain/tests
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "chain"))

import deploy_core as dc  # noqa: E402

EXAMPLE = ROOT / "Docs" / "contracts" / "v1" / "examples" / "valid" / "deployment-manifest.json"


@pytest.fixture
def config():
    return json.loads(dc.CONFIG.read_text(encoding="utf-8"))


@pytest.fixture
def manifest():
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def test_socle_versionne_sans_substitut(config):
    assert [c["name"] for c in config["contracts"]] == ["OrganizationRegistry", "PublicationRegistry"]
    pub = config["contracts"][1]
    assert pub["artifact"] == "src/PublicationRegistry.sol:PublicationRegistry"
    assert pub["constructor"] == ["@OrganizationRegistry"]
    assert {"function": "organizationRegistry", "expect": "@OrganizationRegistry"} in pub["checks"]
    assert dc.config_mocks(config) == []


def test_exemple_du_contrat_sans_substitut(manifest):
    assert manifest["contracts"]["PublicationRegistry"]["artifact"] == "src/PublicationRegistry.sol:PublicationRegistry"
    assert dc.mock_reasons(manifest) == []


def test_core_json_avec_substitut_refuse_avant_compilation_et_connexion(tmp_path, config, monkeypatch):
    bad = copy.deepcopy(config)
    bad["contracts"][1]["mock"] = True
    path = tmp_path / "core.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    called = []
    monkeypatch.setattr(dc, "compile_contracts", lambda: called.append("compile"))
    monkeypatch.setattr(dc, "connect", lambda rpc: called.append("connect"))
    code = dc.main(["deploy", "--config", str(path), "--manifest", str(tmp_path / "m.json"),
                    "--deployer-key-file", str(tmp_path / "absent.hex")])
    assert code == 2 and called == [] and not (tmp_path / "m.json").exists()


def test_manifeste_avec_substitut_incompatible(manifest):
    old = copy.deepcopy(manifest)
    old["contracts"]["PublicationRegistry"].update(
        artifact="src/test/PublicationRegistryDeployMock.sol:PublicationRegistryDeployMock", mock=True)
    reasons = dc.mock_reasons(old)
    assert len(reasons) == 1 and "PublicationRegistry" in reasons[0]


def test_check_refuse_un_manifeste_avec_substitut_sans_connexion(tmp_path, manifest, monkeypatch, capsys):
    old = copy.deepcopy(manifest)
    old["contracts"]["PublicationRegistry"]["mock"] = True
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old), encoding="utf-8")
    monkeypatch.setattr(dc, "connect", lambda rpc: pytest.fail("aucune connexion attendue"))
    assert dc.main(["check", "--manifest", str(path)]) == 3
    assert "substitut de test" in capsys.readouterr().out


def test_check_refuse_un_manifeste_complet_sans_registre_des_publications(tmp_path, manifest, monkeypatch):
    partial = copy.deepcopy(manifest)
    partial["contracts"].pop("PublicationRegistry")
    path = tmp_path / "incomplet.json"
    path.write_text(json.dumps(partial), encoding="utf-8")
    monkeypatch.setattr(dc, "connect", lambda rpc: pytest.fail("aucune connexion attendue"))
    assert dc.main(["check", "--manifest", str(path)]) == 3


def test_option_allow_mock_supprimee():
    with pytest.raises(SystemExit) as exc:
        dc.parser().parse_args(["deploy", "--allow-mock"])
    assert exc.value.code == 2


def test_cle_du_deployeur_dans_le_depot_refusee():
    with pytest.raises(dc.DeployError) as exc:
        dc.load_deployer(ROOT / "deployments" / "cle.hex")
    assert exc.value.code == 2 and "hors du dépôt" in str(exc.value)
