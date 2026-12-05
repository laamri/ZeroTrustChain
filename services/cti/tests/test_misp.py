"""Tests US-010 : configuration isolée, diagnostic PyMISP et contrôle org_admin."""
from __future__ import annotations

import json

import pytest
import requests
from fastapi.testclient import TestClient
from pymisp.exceptions import PyMISPError, PyMISPUnexpectedResponse
from ztc_auth.testing import FakeGateway

from app import main, misp

ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
API_KEY = "cle-api-test-ne-pas-utiliser-en-production"


@pytest.fixture
def gateway(tmp_path):
    return FakeGateway(tmp_path / "gateway", "org-a", ORG_A)


@pytest.fixture
def client(monkeypatch, tmp_path, gateway):
    secrets = tmp_path / "misp-secrets"
    secrets.mkdir()
    (secrets / "misp_api_key").write_text(API_KEY, encoding="utf-8")
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MISP_SECRETS_DIR", str(secrets))
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    with TestClient(main.create_app()) as test_client:
        yield test_client


class FakePyMISP:
    outcome = "ok"
    received_key = None

    def __init__(self, url, key, **kwargs):
        type(self).received_key = key
        if type(self).outcome == "auth":
            raise PyMISPError("Unable to get user settings: (403, authentication failed)")
        if type(self).outcome == "unavailable":
            try:
                raise requests.exceptions.ConnectionError("connection refused")
            except requests.exceptions.ConnectionError as exc:
                raise PyMISPError("Unable to connect to MISP") from exc
        if type(self).outcome == "invalid":
            raise PyMISPUnexpectedResponse("unexpected response")
        self._misp_version = (2, 5, 53)


def configure(client, gateway):
    return client.put(
        main.MISP_CONFIG_PATH,
        json={"url": "https://misp-a.example.test", "secret_ref": "misp_api_key"},
        headers=gateway.headers("org_admin", "cti"),
    )


def test_config_admin_et_reference_secrete_sans_valeur(client, gateway):
    response = configure(client, gateway)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body == {
        "configured": True,
        "url": "https://misp-a.example.test",
        "secret_ref": "misp_api_key",
    }
    assert API_KEY not in response.text
    stored = json.loads((client.app.state.misp_config_store.path).read_text()) if hasattr(client.app.state, "misp_config_store") else None
    # Le fichier persistant ne contient qu'une référence, jamais la clé elle-même.
    assert stored is None or API_KEY not in json.dumps(stored)


def test_get_config_non_configuree(client, gateway):
    response = client.get(main.MISP_CONFIG_PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == 200
    assert response.json() == {"configured": False, "url": None, "secret_ref": None}


def test_diagnostic_reussi_et_cle_absente_de_la_reponse(client, gateway, monkeypatch):
    configure(client, gateway)
    monkeypatch.setattr(misp, "PyMISP", FakePyMISP)
    FakePyMISP.outcome = "ok"
    response = client.post(main.MISP_DIAGNOSTIC_PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == 200, response.text
    assert response.json() == {
        "status": "connected",
        "url": "https://misp-a.example.test",
        "version": "2.5.53",
    }
    assert API_KEY not in response.text
    assert FakePyMISP.received_key == API_KEY


@pytest.mark.parametrize(
    ("outcome", "code", "status"),
    [
        ("auth", "MISP_AUTHENTICATION_FAILED", 502),
        ("unavailable", "MISP_UNREACHABLE", 503),
        ("invalid", "MISP_INVALID_RESPONSE", 502),
    ],
)
def test_diagnostic_classe_les_erreurs(client, gateway, monkeypatch, outcome, code, status):
    configure(client, gateway)
    monkeypatch.setattr(misp, "PyMISP", FakePyMISP)
    FakePyMISP.outcome = outcome
    response = client.post(main.MISP_DIAGNOSTIC_PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == status
    assert response.json()["code"] == code
    assert API_KEY not in response.text


def test_lecteur_ne_peut_pas_lire_ni_modifier_config(client, gateway):
    read = client.get(main.MISP_CONFIG_PATH, headers=gateway.headers("reader", "cti"))
    write = client.put(
        main.MISP_CONFIG_PATH,
        json={"url": "https://misp-b.example.test", "secret_ref": "misp_api_key"},
        headers=gateway.headers("reader", "cti"),
    )
    diagnose = client.post(main.MISP_DIAGNOSTIC_PATH, headers=gateway.headers("reader", "cti"))
    assert [read.status_code, write.status_code, diagnose.status_code] == [403, 403, 403]


def test_jeton_d_une_autre_organisation_refuse(client, tmp_path):
    other = FakeGateway(tmp_path / "gateway-b", "org-b", ORG_B)
    response = client.get(main.MISP_CONFIG_PATH, headers=other.headers("org_admin", "cti"))
    assert response.status_code == 401


@pytest.mark.parametrize("secret_ref", ["../misp_api_key", "..", "folder/key", ""])
def test_reference_secrete_refusee(client, gateway, secret_ref):
    response = client.put(
        main.MISP_CONFIG_PATH,
        json={"url": "https://misp-a.example.test", "secret_ref": secret_ref},
        headers=gateway.headers("org_admin", "cti"),
    )
    assert response.status_code == 422


@pytest.mark.parametrize("url", ["http://misp-a", "https://user:pass@misp-a", "https://misp-a/path?q=x"])
def test_url_misp_non_securisee_ou_mal_formee_refusee(client, gateway, url):
    response = client.put(
        main.MISP_CONFIG_PATH,
        json={"url": url, "secret_ref": "misp_api_key"},
        headers=gateway.headers("org_admin", "cti"),
    )
    assert response.status_code == 422


def test_configuration_persistante_refuse_un_autre_org(client, gateway):
    configure(client, gateway)
    config_path = client.app.state.misp_config_store.path
    data = json.loads(config_path.read_text(encoding="utf-8"))
    data["org_id"] = ORG_B
    config_path.write_text(json.dumps(data), encoding="utf-8")
    response = client.get(main.MISP_CONFIG_PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == 403
    assert response.json()["code"] == "ACCESS_DENIED"


def test_secret_absent_refuse_diagnostic(client, gateway, monkeypatch):
    configure(client, gateway)
    monkeypatch.setattr(misp, "PyMISP", FakePyMISP)
    (client.app.state.settings.misp_secrets_dir / "misp_api_key").unlink()
    response = client.post(main.MISP_DIAGNOSTIC_PATH, headers=gateway.headers("org_admin", "cti"))
    assert response.status_code == 422
    assert response.json()["code"] == "VALIDATION_FAILED"
