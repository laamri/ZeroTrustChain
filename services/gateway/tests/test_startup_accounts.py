"""Démarrage de la passerelle et initialisation contrôlée des comptes."""
from __future__ import annotations

import io
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import accounts, config, main
from app.store import Store

from conftest import ORG_A_ID, make_settings


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A_ID)
    monkeypatch.setenv("ORG_KIND", "participant")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    return tmp_path


def test_sante(env):
    with TestClient(main.create_app()) as c:
        r = c.get(main.HEALTH_PATH)
    assert r.status_code == 200
    assert r.json() == {"service": "gateway", "status": "ok", "organization": "org-a"}


def test_pas_de_documentation_exposee_et_route_inconnue_en_problem_json(env):
    with TestClient(main.create_app()) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404
        r = c.get("/api/v1/inconnue")
    assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"


@pytest.mark.parametrize("var,valeur", [
    ("ORG_SLUG", ""), ("ORG_SLUG", "../org-a"), ("ORG_ID", ""), ("ORG_ID", "0x1234"),
    ("ORG_ID", ORG_A_ID.upper()), ("ORG_KIND", "admin"), ("SESSION_TTL_SECONDS", "0"),
    ("SESSION_TTL_SECONDS", "999999"), ("SESSION_TTL_SECONDS", "abc"),
    ("AUDIT_RETENTION_DAYS", "0"), ("AUDIT_RETENTION_DAYS", "366"),
    ("AUDIT_MAX_EVENTS", "999"), ("AUDIT_MAX_EVENTS", "1000001"),
])
def test_demarrage_refuse_configuration_invalide(env, monkeypatch, var, valeur):
    monkeypatch.setenv(var, valeur)
    with pytest.raises(config.ConfigError):
        main.create_app()


def test_cle_de_session_generee_une_fois_et_privee(env):
    main.create_app()
    key_path = env / "keys" / "session-hmac.key"
    first = key_path.read_bytes()
    main.create_app()
    assert key_path.read_bytes() == first and len(first) == 32
    import os
    if os.name == "posix":
        assert key_path.stat().st_mode & 0o077 == 0


def test_seed_demo_genere_des_mots_de_passe_aleatoires_sans_ecraser(env, capsys):
    assert accounts.main(["seed-demo"]) == 0
    out = capsys.readouterr().out
    assert "admin-a" in out and "analyste-a" in out and "lecteur-a" in out and "desactive-a" in out
    store = Store(env / "gateway.sqlite3")
    users = {u.username: u for u in store.list_users()}
    assert users["analyste-a"].role == "contributor" and users["desactive-a"].disabled
    hashes = {u.username: u.password_hash for u in users.values()}
    # Mots de passe affichés une fois, jamais stockés en clair.
    printed = [line.split()[2] for line in out.splitlines() if line.startswith("  ")]
    raw = (env / "gateway.sqlite3").read_bytes()
    assert printed and all(p.encode() not in raw for p in printed)
    # Une seconde exécution ne remplace aucun compte.
    assert accounts.main(["seed-demo"]) == 0
    assert "aucun compte créé" in capsys.readouterr().out
    assert {u.username: u.password_hash for u in store.list_users()} == hashes
    store.close()


def test_coordinateur_seulement_sur_l_instance_de_gouvernance(env, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
    with pytest.raises(SystemExit):
        accounts.main(["create", "--username", "coord", "--role", "coordinator", "--password-stdin"])
    monkeypatch.setenv("ORG_KIND", "governance")
    monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
    assert accounts.main(["create", "--username", "coord", "--role", "coordinator", "--password-stdin"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
    with pytest.raises(SystemExit):
        accounts.main(["create", "--username", "admin", "--role", "org_admin", "--password-stdin"])


def test_creation_refuse_mot_de_passe_trop_court_et_doublon(env, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("court\n"))
    with pytest.raises(SystemExit):
        accounts.main(["create", "--username", "alice", "--role", "reader", "--password-stdin"])
    for expected in (0, None):
        monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
        if expected == 0:
            assert accounts.main(["create", "--username", "alice", "--role", "reader", "--password-stdin"]) == 0
        else:
            with pytest.raises(SystemExit):
                accounts.main(["create", "--username", "Alice", "--role", "reader", "--password-stdin"])


def test_list_n_affiche_ni_hachage_ni_mot_de_passe(env, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
    accounts.main(["create", "--username", "alice", "--role", "reader", "--password-stdin"])
    capsys.readouterr()
    accounts.main(["list"])
    out = capsys.readouterr().out
    assert "alice" in out and "$argon2" not in out and "un-mot-de-passe-solide" not in out


def test_desactivation_par_l_operateur(env, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("un-mot-de-passe-solide\n"))
    accounts.main(["create", "--username", "alice", "--role", "reader", "--password-stdin"])
    assert accounts.main(["disable", "--username", "alice"]) == 0
    db = sqlite3.connect(env / "gateway.sqlite3")
    assert db.execute("SELECT disabled FROM users WHERE username='alice'").fetchone() == (1,)
    db.close()


def test_fixture_demo_ne_contient_aucun_mot_de_passe():
    data = json.loads(accounts.DEFAULT_FIXTURES.read_text(encoding="utf-8"))
    for entries in data["organizations"].values():
        for entry in entries:
            assert set(entry) <= {"username", "role", "disabled"}


def test_store_refuse_un_hachage_non_argon2id(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    # Contrainte CHECK de la base : seul un hachage Argon2id peut être stocké.
    with pytest.raises(ValueError):
        store.create_user("alice", "$2b$12$bcrypt-interdit", "reader")
    assert store.get_user_by_username("alice") is None
    store.close()


def test_store_refuse_role_inconnu(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    with pytest.raises(ValueError):
        store.create_user("alice", "$argon2id$x", "superadmin")
    store.close()


def test_settings_de_test_valides(tmp_path):
    assert make_settings(tmp_path).org_id == ORG_A_ID
