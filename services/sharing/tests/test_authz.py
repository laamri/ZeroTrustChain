"""US-009 : le service sharing applique la matrice des rôles partagée (aucune copie locale)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from ztc_auth import AuthConfigError, RoleMatrix
from ztc_auth.testing import FakeGateway, matrix_cases

from app import config, main

SERVICE = config.SERVICE_NAME
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
MATRIX = RoleMatrix.load()
CASES = matrix_cases(MATRIX, SERVICE)


@pytest.fixture
def gw(tmp_path):
    return FakeGateway(tmp_path / "gw", "org-a", ORG_A)


@pytest.fixture
def client(monkeypatch, tmp_path, gw):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gw.public_key_file))
    with TestClient(main.create_app()) as c:
        yield c


def test_le_service_a_des_routes_dans_la_matrice():
    assert CASES, "aucune opération pour ce service dans la matrice"


@pytest.mark.parametrize("operation_id,method,path,role", CASES, ids=[f"{c[0]}-{c[3]}" for c in CASES])
def test_matrice_appliquee(client, gw, operation_id, method, path, role):
    op = MATRIX.operation(operation_id)
    r = client.request(method, path, json={}, headers=gw.headers(role, SERVICE))
    if path == main.HEALTH_PATH:
        # Sonde de santé déclarée publique (statut et organisation seulement, aucune donnée).
        assert r.status_code == 200, r.text
    elif not op.human_roles:
        # Route réservée aux appels de service : refusée à tout utilisateur (refus par défaut).
        assert r.status_code == 401, r.text
    elif op.allows(role):
        if operation_id == "publishProvisionedEncryptionKey":
            # Local authentication succeeded; the separate server-issued admin delegation is also mandatory.
            assert r.status_code == 422, r.text  # this matrix probe sends an empty command body
            return
        # Autorisé : la logique métier n'est pas livrée, la route répond 404 après le contrôle.
        assert r.status_code not in (401, 403), r.text
    else:
        assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN", r.text


PROTECTED = [c for c in CASES if c[3] == "org_admin" and c[2] != main.HEALTH_PATH]


@pytest.mark.parametrize("operation_id,method,path,role", PROTECTED, ids=[c[0] for c in PROTECTED])
def test_sans_jeton_refuse(client, operation_id, method, path, role):
    r = client.request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED"


def test_jeton_d_une_autre_organisation_refuse(client, gw, tmp_path):
    op = next(o for o in MATRIX.operations if o.service == SERVICE and o.human_roles)
    path = next(c[2] for c in CASES if c[0] == op.operation_id)
    other = FakeGateway(tmp_path / "gw-b", "org-b", ORG_B)
    r = client.request(op.method, path, json={}, headers=other.headers("org_admin", SERVICE))
    assert r.status_code == 401
    r = client.request(op.method, path, json={}, headers=gw.headers("org_admin", SERVICE, org_id=ORG_B))
    assert r.status_code == 403 and r.json()["code"] == "ACCESS_DENIED"


def test_jeton_pour_un_autre_service_refuse(client, gw):
    op = next(o for o in MATRIX.operations if o.service == SERVICE and o.human_roles)
    path = next(c[2] for c in CASES if c[0] == op.operation_id)
    other = "cti" if SERVICE != "cti" else "sharing"
    assert client.request(op.method, path, json={}, headers=gw.headers("org_admin", other)).status_code == 401


def test_role_inconnu_refuse(client, gw):
    op = next(o for o in MATRIX.operations if o.service == SERVICE and o.human_roles)
    path = next(c[2] for c in CASES if c[0] == op.operation_id)
    token = gw.raw_token(SERVICE, role="superadmin")
    r = client.request(op.method, path, json={}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"


def test_sante_reste_publique(client):
    assert client.get(main.HEALTH_PATH).status_code == 200


def test_demarrage_refuse_sans_org_id(monkeypatch):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", "0x1234")
    with pytest.raises(AuthConfigError):
        main.create_app()
