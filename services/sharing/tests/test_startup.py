"""Test de démarrage : le service démarre avec une configuration d'exemple et refuse une configuration invalide."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import config, main

HEALTH = main.HEALTH_PATH
SERVICE = config.SERVICE_NAME


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    with TestClient(main.create_app()) as c:
        yield c


def test_health_ok(client):
    r = client.get(HEALTH)
    assert r.status_code == 200
    assert r.json() == {"service": SERVICE, "status": "ok", "organization": "org-a"}


def test_route_inconnue_refusee(client):
    assert client.get("/api/v1/unknown").status_code == 404


def test_pas_de_documentation_exposee(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


@pytest.mark.parametrize("valeur", ["", "orgA", "org-", "../org-a", "org-a;rm"])
def test_demarrage_refuse_sans_organisation_valide(monkeypatch, valeur):
    monkeypatch.setenv("ORG_SLUG", valeur)
    with pytest.raises(config.ConfigError):
        main.create_app()


def test_demarrage_refuse_sans_variable(monkeypatch):
    monkeypatch.delenv("ORG_SLUG", raising=False)
    with pytest.raises(config.ConfigError):
        main.create_app()
