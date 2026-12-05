"""Matrice des rôles : chargement unique, correspondance des routes, refus par défaut."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ztc_auth import RoleMatrix
from ztc_auth.matrix import ENV_VAR, REPO_DEFAULT


@pytest.fixture(scope="module")
def matrix():
    return RoleMatrix.load()


def test_version_et_roles_du_contrat(matrix):
    assert matrix.version == "1.0.0"
    assert matrix.roles == ("coordinator", "org_admin", "contributor", "reader")


def test_routes_templatees(matrix):
    op = matrix.match("POST", "/api/v1/sharing/drafts/abc/publish", {"sharing"})
    assert op.operation_id == "publishDraft" and op.roles == {"contributor", "org_admin"}
    assert matrix.match("GET", "/api/v1/sharing/drafts/abc", {"sharing"}).operation_id == "getDraft"
    assert matrix.match("GET", "/api/v1/sharing/drafts/abc/def", {"sharing"}) is None
    assert matrix.match("GET", "/api/v1/sharing/drafts/", {"sharing"}) is None


def test_un_service_ne_voit_que_ses_routes(matrix):
    assert matrix.match("GET", "/api/v1/cti/events", {"sharing"}) is None
    assert matrix.match("GET", "/api/v1/cti/events", {"cti"}).operation_id == "listEvents"


def test_methode_non_declaree(matrix):
    assert matrix.match("DELETE", "/api/v1/cti/events", {"cti"}) is None


def test_lecteur_ne_publie_pas_selon_la_matrice(matrix):
    assert "publishDraft" not in matrix.allowed_operations("reader")
    assert "listCatalog" in matrix.allowed_operations("reader")
    assert "updateUserRole" in matrix.allowed_operations("org_admin")
    assert matrix.allowed_operations("superadmin") == []


def test_refus_par_defaut_obligatoire():
    with pytest.raises(ValueError):
        RoleMatrix({"version": "1", "roles": [], "default": "allow", "operations": []})


def test_fichier_unique_charge_par_variable_d_environnement(tmp_path, monkeypatch):
    copy = tmp_path / "m.json"
    source = Path(os.environ.get(ENV_VAR) or REPO_DEFAULT)  # dépôt, ou image Docker (/opt/ztc)
    copy.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setenv(ENV_VAR, str(copy))
    assert RoleMatrix.load().version == json.loads(copy.read_text(encoding="utf-8"))["version"]
