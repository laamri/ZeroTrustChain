"""US-008 : connexion, session, expiration, falsification, déconnexion, limitation."""
from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid

import jwt
import pytest

from app import ratelimit, sessions
from app.sessions import COOKIE_NAME, SESSION_AUDIENCE

from conftest import ORG_A_ID

LOGIN = "/api/v1/auth/login"
LOGOUT = "/api/v1/auth/logout"
SESSION = "/api/v1/auth/session"
PROBLEM_KEYS = {"type", "title", "status", "code", "correlation_id", "detail", "instance", "errors"}


def assert_problem(response, status: int, code: str) -> dict:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert set(body) <= PROBLEM_KEYS
    assert body["code"] == code and body["status"] == status
    assert body["type"].startswith("https://contracts.zerotrustchain.local/v1/errors/")
    assert uuid.UUID(body["correlation_id"]).version == 4
    return body


def session_token(org) -> str:
    return org.client.cookies.get(COOKIE_NAME)


def instance_key(org) -> bytes:
    return (org.settings.data_dir / "keys" / "session-hmac.key").read_bytes()


def claims_for(org, **overrides) -> dict:
    now = int(time.time())
    base = jwt.decode(session_token(org), options={"verify_signature": False})
    base.update({"iat": now, "exp": now + 600})
    base.update(overrides)
    return base


# ------------------------------------------------------------------ critère 1 : succès
def test_connexion_reussie_ouvre_une_session_et_montre_l_organisation(org):
    r = org.login("analyste-a")
    assert r.status_code == 204
    assert r.content == b""
    s = org.client.get(SESSION)
    assert s.status_code == 200
    body = s.json()
    assert body["org_id"] == ORG_A_ID
    assert body["org_name"] == "Organisation A"
    assert body["role"] == "contributor"
    assert body["username"] == "analyste-a"
    assert uuid.UUID(body["user_id"]).version == 4
    assert set(body) == {"user_id", "org_id", "role", "username", "org_name"}
    assert s.headers["cache-control"] == "no-store"


def test_cookie_host_httponly_secure_samesite_strict(org):
    r = org.login("lecteur-a")
    cookie = r.headers["set-cookie"]
    attrs = [a.strip().lower() for a in cookie.split(";")]
    assert cookie.startswith(f"{COOKIE_NAME}=")
    assert "httponly" in attrs and "secure" in attrs and "samesite=strict" in attrs and "path=/" in attrs
    assert not any(a.startswith("domain=") for a in attrs), "un cookie __Host- ne doit pas avoir de Domain"
    assert f"max-age={org.settings.session_ttl_seconds}" in attrs


def test_jeton_borne_porte_utilisateur_organisation_role(org):
    org.login("admin-a")
    claims = jwt.decode(session_token(org), instance_key(org), algorithms=["HS256"], audience=SESSION_AUDIENCE)
    assert claims["org_id"] == ORG_A_ID and claims["role"] == "org_admin" and claims["typ"] == "session"
    assert claims["exp"] - claims["iat"] == org.settings.session_ttl_seconds
    assert "password" not in claims and "username" not in claims


def test_le_cookie_n_est_jamais_envoye_hors_https(org):
    org.login("lecteur-a")
    from fastapi.testclient import TestClient
    plain = TestClient(org.app, base_url="http://org-a.localhost")
    plain.cookies = org.client.cookies
    assert plain.get(SESSION).status_code == 401


# ------------------------------------------------------------------ critère 2 : refus sans divulgation
def test_mot_de_passe_errone_refuse(org):
    wrong = org.passwords["analyste-a"] + "x"
    r = org.login("analyste-a", wrong)
    body = assert_problem(r, 401, "UNAUTHENTICATED")
    assert "set-cookie" not in r.headers
    assert wrong not in r.text and org.passwords["analyste-a"] not in r.text
    assert org.client.get(SESSION).status_code == 401


def test_utilisateur_inconnu_et_mauvais_mot_de_passe_indiscernables(org):
    a = org.login("analyste-a", "mauvais-mot-de-passe").json()
    b = org.login("personne", "mauvais-mot-de-passe").json()
    for body in (a, b):
        body.pop("correlation_id")
    assert a == b


def test_utilisateur_desactive_refuse_meme_avec_le_bon_mot_de_passe(org):
    r = org.login("desactive-a")
    body = assert_problem(r, 401, "UNAUTHENTICATED")
    assert "set-cookie" not in r.headers
    # Même réponse qu'un mauvais mot de passe : l'état du compte n'est pas divulgué.
    assert body["detail"] == org.login("analyste-a", "mauvais-mot-de-passe").json()["detail"]


def test_desactivation_ferme_les_sessions_ouvertes(org):
    org.login("lecteur-a")
    assert org.client.get(SESSION).status_code == 200
    org.store.set_disabled("lecteur-a", True)
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")


def test_jeton_expire_refuse(org):
    org.login("analyste-a")
    past = int(time.time()) - 10
    expired = jwt.encode(claims_for(org, iat=past - 600, exp=past), instance_key(org), algorithm="HS256")
    org.client.cookies.set(COOKIE_NAME, expired)
    body = assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")
    assert expired not in str(body)


def test_session_expiree_cote_serveur_refusee_meme_si_le_jeton_semble_valide(org):
    org.login("analyste-a")
    db = sqlite3.connect(org.settings.data_dir / "gateway.sqlite3")
    db.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 1,))
    db.commit()
    db.close()
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")


@pytest.mark.parametrize("alteration", ["role", "signature", "alg-none", "autre-cle", "autre-org", "audience"])
def test_jeton_falsifie_refuse(org, alteration):
    org.login("lecteur-a")
    key = instance_key(org)
    token = session_token(org)
    if alteration == "role":
        # Élévation de privilège : rôle modifié, signature d'origine conservée.
        header, _, sig = token.split(".")
        payload = jwt.utils.base64url_encode(json.dumps(claims_for(org, role="org_admin")).encode()).decode()
        forged = f"{header}.{payload}.{sig}"
    elif alteration == "signature":
        forged = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    elif alteration == "alg-none":
        forged = jwt.encode(claims_for(org, role="org_admin"), None, algorithm="none")
    elif alteration == "autre-cle":
        forged = jwt.encode(claims_for(org), b"x" * 32, algorithm="HS256")
    elif alteration == "autre-org":
        forged = jwt.encode(claims_for(org, org_id="0x" + "11" * 32), key, algorithm="HS256")
    else:
        forged = jwt.encode(claims_for(org, aud="ztc:sharing"), key, algorithm="HS256")
    org.client.cookies.set(COOKIE_NAME, forged)
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")


def test_changement_de_role_invalide_la_session(org):
    org.login("lecteur-a")
    db = sqlite3.connect(org.settings.data_dir / "gateway.sqlite3")
    db.execute("UPDATE users SET role = 'org_admin' WHERE username = 'lecteur-a'")
    db.commit()
    db.close()
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")


def test_session_d_une_organisation_refusee_par_une_autre(org, org_b):
    org.login("admin-a")
    org_b.client.cookies.set(COOKIE_NAME, session_token(org))
    assert_problem(org_b.client.get(SESSION), 401, "UNAUTHENTICATED")


def test_route_protegee_sans_session_refusee(org):
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")
    assert_problem(org.client.post(LOGOUT), 401, "UNAUTHENTICATED")


# ------------------------------------------------------------------ critère 3 : déconnexion
def test_deconnexion_revoque_la_session_et_bloque_sa_reutilisation(org):
    org.login("analyste-a")
    token = session_token(org)
    r = org.client.post(LOGOUT)
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert cookie.startswith(f"{COOKIE_NAME.lower()}=") and "max-age=0" in cookie
    # Réutilisation du jeton capturé avant la déconnexion : refusée côté serveur.
    org.client.cookies.set(COOKIE_NAME, token)
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")
    assert_problem(org.client.post(LOGOUT), 401, "UNAUTHENTICATED")


def test_nouvelle_connexion_ferme_la_session_precedente_du_navigateur(org):
    org.login("analyste-a")
    first = session_token(org)
    org.login("analyste-a")
    org.client.cookies.set(COOKIE_NAME, first)
    assert_problem(org.client.get(SESSION), 401, "UNAUTHENTICATED")


# ------------------------------------------------------------------ critère 4 : limitation, aucun mot de passe exposé
def test_trop_d_essais_bloque_meme_le_bon_mot_de_passe(org):
    limit = org.settings.login_max_failures_per_user
    for _ in range(limit):
        assert org.login("analyste-a", "mauvais-mot-de-passe").status_code == 401
    r = org.login("analyste-a")
    assert_problem(r, 429, "RATE_LIMITED")
    assert 1 <= int(r.headers["retry-after"]) <= org.settings.login_window_seconds
    assert "set-cookie" not in r.headers
    # Un autre compte n'est pas bloqué par ces échecs.
    assert org.login("lecteur-a").status_code == 204


def test_blocage_leve_apres_la_fenetre(org, monkeypatch):
    for _ in range(org.settings.login_max_failures_per_user):
        org.login("analyste-a", "mauvais-mot-de-passe")
    assert org.login("analyste-a").status_code == 429
    later = time.time() + org.settings.login_window_seconds + 1
    monkeypatch.setattr(ratelimit.time, "time", lambda: later)
    monkeypatch.setattr(sessions.time, "time", lambda: later)
    assert org.login("analyste-a").status_code == 204


def test_limite_par_client_contre_le_balayage_d_identifiants(tmp_path):
    from conftest import Org, make_settings
    o = Org(make_settings(tmp_path / "o", login_max_failures_per_client=3))
    o.add_user("lecteur-a", "reader")
    with o.client:
        for name in ("u1", "u2", "u3"):
            assert o.login(name, "mauvais-mot-de-passe").status_code == 401
        assert_problem(o.login("lecteur-a"), 429, "RATE_LIMITED")


def test_aucun_mot_de_passe_dans_les_logs_reponses_ni_stockage(org, caplog):
    caplog.set_level(logging.DEBUG)
    good = org.passwords["admin-a"]
    wrong = "Mauvais-Secret-" + good[:6]
    org.login("admin-a", wrong)
    r = org.login("admin-a")
    s = org.client.get(SESSION)
    org.client.post(LOGOUT)
    for secret in (good, wrong):
        assert secret not in caplog.text
        assert secret not in r.text + s.text + str(r.headers) + str(s.headers)
    raw = b"".join(p.read_bytes() for p in org.settings.data_dir.rglob("*") if p.is_file())
    assert good.encode() not in raw and wrong.encode() not in raw
    db = sqlite3.connect(org.settings.data_dir / "gateway.sqlite3")
    hashes = [h for (h,) in db.execute("SELECT password_hash FROM users")]
    db.close()
    assert hashes and all(h.startswith("$argon2id$") for h in hashes)


def test_validation_ne_renvoie_jamais_la_valeur_saisie(org):
    short = "court-123"  # moins de 12 caractères : refusé par le contrat
    r = org.client.post(LOGIN, json={"username": "admin-a", "password": short})
    body = assert_problem(r, 422, "VALIDATION_FAILED")
    assert short not in r.text
    assert any(e["pointer"] == "/password" for e in body["errors"])


@pytest.mark.parametrize("payload", [
    {"username": "admin-a"},
    {"username": "admin-a", "password": "x" * 20, "role": "org_admin"},
    {"username": "a" * 65, "password": "x" * 20},
])
def test_corps_non_conforme_refuse(org, payload):
    assert_problem(org.client.post(LOGIN, json=payload), 422, "VALIDATION_FAILED")


def test_formulaire_hors_json_refuse(org):
    # Un formulaire HTML d'un autre site ne peut pas ouvrir de session.
    r = org.client.post(LOGIN, data={"username": "admin-a", "password": org.passwords["admin-a"]})
    assert_problem(r, 422, "VALIDATION_FAILED")
    assert "set-cookie" not in r.headers
