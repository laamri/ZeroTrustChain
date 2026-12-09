"""US-016 : invitation, activation à usage unique, rôles, désactivation et isolation entre organisations."""
from __future__ import annotations

import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from app import collaborators

from conftest import new_password

USERS = "/api/v1/auth/users"
ACTIVATE = "/api/v1/auth/activations"
SESSION = "/api/v1/auth/session"


def as_admin(org, username="admin-a"):
    client = TestClient(org.app, base_url=f"https://{org.settings.org_slug}.localhost")
    assert org.login(username, client=client).status_code == 204
    return client


def browser(org):
    return TestClient(org.app, base_url=f"https://{org.settings.org_slug}.localhost")


def invite(admin, username="nouvel-analyste", role="contributor"):
    response = admin.post(USERS, json={"username": username, "role": role})
    assert response.status_code == 201, response.text
    return response.json()


def activate(org, token, password=None):
    return browser(org).post(ACTIVATE, json={"token": token, "password": password or new_password()})


def status_of(admin, username):
    return next(u for u in admin.get(USERS).json()["items"] if u["username"] == username)


@pytest.fixture
def admin(org):
    with as_admin(org) as client:
        yield client


# ------------------------------------------------------------------ critère 1 : bonne organisation, bon rôle

def test_invitation_puis_activation_rejoint_l_organisation_avec_le_role_prevu(org, admin):
    created = invite(admin, role="reader")
    assert created["status"] == "invited" and created["role"] == "reader"
    assert uuid.UUID(created["user_id"]).version == 4
    assert len(created["invitation"]["token"]) == 43
    assert created["invitation"]["expires_at"].endswith("Z")
    assert status_of(admin, "nouvel-analyste")["status"] == "invited"

    # Avant activation, aucune connexion possible (mot de passe provisoire inconnu, compte inactif).
    assert browser(org).post("/api/v1/auth/login",
                             json={"username": "nouvel-analyste", "password": new_password()}).status_code == 401

    password = new_password()
    response = activate(org, created["invitation"]["token"], password)
    assert response.status_code == 200, response.text
    assert response.json() == {"username": "nouvel-analyste", "role": "reader", "org_name": "Organisation A"}

    user = browser(org)
    assert org.login("nouvel-analyste", password, client=user).status_code == 204
    session = user.get(SESSION).json()
    assert session["org_id"] == org.settings.org_id and session["role"] == "reader"
    assert status_of(admin, "nouvel-analyste")["status"] == "active"


def test_compte_active_n_existe_pas_dans_une_autre_organisation(org, org_b, admin):
    created = invite(admin)
    password = new_password()
    assert activate(org, created["invitation"]["token"], password).status_code == 200
    other = org_b.client.post("/api/v1/auth/login", json={"username": "nouvel-analyste", "password": password})
    assert other.status_code == 401
    # Le jeton d'une organisation n'active rien ailleurs.
    second = invite(admin, "autre-analyste")
    assert activate(org_b, second["invitation"]["token"]).status_code == 401


def test_jeton_stocke_uniquement_sous_forme_d_empreinte(org, admin):
    token = invite(admin)["invitation"]["token"]
    db = sqlite3.connect(org.settings.data_dir / "gateway.sqlite3")
    dump = "\n".join(db.iterdump())
    db.close()
    assert token not in dump
    listing = admin.get(USERS).text
    assert token not in listing and "argon2" not in listing and "password" not in listing


def test_liste_des_collaborateurs(org, admin):
    invite(admin)
    items = {u["username"]: u for u in admin.get(USERS).json()["items"]}
    assert items["admin-a"]["status"] == "active" and items["admin-a"]["invitation_expires_at"] is None
    assert items["desactive-a"]["status"] == "disabled"
    assert items["nouvel-analyste"]["status"] == "invited"
    assert items["nouvel-analyste"]["invitation_expires_at"].endswith("Z")
    assert set(items["admin-a"]) == {"user_id", "username", "role", "status", "created_at", "invitation_expires_at"}


def test_identifiant_deja_utilise(admin):
    response = admin.post(USERS, json={"username": "analyste-a", "role": "reader"})
    assert response.status_code == 409


@pytest.mark.parametrize("username", ["ab", "Nom Avec Espace", "../x", "é" * 4])
def test_identifiant_invalide(admin, username):
    assert admin.post(USERS, json={"username": username, "role": "reader"}).status_code == 422


# ------------------------------------------------------------------ critère 2 : jeton expiré ou déjà utilisé

def test_jeton_a_usage_unique(org, admin):
    token = invite(admin)["invitation"]["token"]
    assert activate(org, token).status_code == 200
    second = activate(org, token)
    assert second.status_code == 401
    assert second.json()["detail"] == collaborators.INVALID_ACTIVATION


def test_jeton_expire_apres_la_duree_prevue(org, admin, monkeypatch):
    token = invite(admin)["invitation"]["token"]
    real_time = collaborators.time.time
    monkeypatch.setattr(collaborators.time, "time", lambda: real_time() + org.settings.activation_ttl_seconds + 1)
    assert activate(org, token).status_code == 401


def test_jeton_expire_signale_dans_la_liste(org, admin):
    token = invite(admin)["invitation"]["token"]
    db = sqlite3.connect(org.settings.data_dir / "gateway.sqlite3")
    db.execute("UPDATE activations SET expires_at = expires_at - ?", (org.settings.activation_ttl_seconds + 1,))
    db.commit()
    db.close()
    assert activate(org, token).status_code == 401
    listed = status_of(admin, "nouvel-analyste")
    assert listed["status"] == "invitation_expired" and listed["invitation_expires_at"] is None


def test_nouvelle_invitation_annule_la_precedente(org, admin):
    created = invite(admin)
    renewed = admin.post(f"{USERS}/{created['user_id']}/invitation")
    assert renewed.status_code == 201
    assert renewed.json()["token"] != created["invitation"]["token"]
    assert activate(org, created["invitation"]["token"]).status_code == 401
    assert activate(org, renewed.json()["token"]).status_code == 200


@pytest.mark.parametrize("token", ["", "x" * 43, "a" * 42, "pas un jeton !"])
def test_jeton_inconnu_ou_mal_forme(org, token):
    response = activate(org, token)
    assert response.status_code in (401, 422)


def test_mot_de_passe_trop_court_ne_consomme_pas_le_jeton(org, admin):
    token = invite(admin)["invitation"]["token"]
    weak = browser(org).post(ACTIVATE, json={"token": token, "password": "court"})
    assert weak.status_code == 422
    assert activate(org, token).status_code == 200


def test_activation_limitee(org):
    for _ in range(org.settings.login_max_failures_per_user):
        assert activate(org, "b" * 43).status_code == 401
    limited = activate(org, "b" * 43)
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) > 0


def test_invitation_d_un_compte_deja_active_refusee(org, admin):
    analyste = next(u for u in admin.get(USERS).json()["items"] if u["username"] == "analyste-a")
    assert admin.post(f"{USERS}/{analyste['user_id']}/invitation").status_code == 409


# ------------------------------------------------------------------ critère 3 : désactivation et sessions

def test_desactivation_bloque_la_session_existante(org, admin):
    user = as_admin(org, "analyste-a")
    assert user.get(SESSION).status_code == 200
    target = status_of(admin, "analyste-a")
    response = admin.patch(f"{USERS}/{target['user_id']}", json={"disabled": True})
    assert response.status_code == 200 and response.json()["status"] == "disabled"
    assert user.get(SESSION).status_code == 401
    assert org.login("analyste-a", client=browser(org)).status_code == 401


def test_reactivation_d_un_compte_desactive(org, admin):
    target = status_of(admin, "desactive-a")
    response = admin.patch(f"{USERS}/{target['user_id']}", json={"disabled": False})
    assert response.status_code == 200 and response.json()["status"] == "active"
    assert org.login("desactive-a", client=browser(org)).status_code == 204


def test_changement_de_role_ferme_les_sessions(org, admin):
    user = as_admin(org, "lecteur-a")
    target = status_of(admin, "lecteur-a")
    response = admin.patch(f"{USERS}/{target['user_id']}", json={"role": "contributor"})
    assert response.status_code == 200 and response.json()["role"] == "contributor"
    assert user.get(SESSION).status_code == 401
    fresh = as_admin(org, "lecteur-a")
    assert fresh.get(SESSION).json()["role"] == "contributor"


def test_desactiver_un_invite_annule_son_invitation(org, admin):
    created = invite(admin)
    assert admin.patch(f"{USERS}/{created['user_id']}", json={"disabled": True}).status_code == 200
    assert activate(org, created["invitation"]["token"]).status_code == 401
    assert status_of(admin, "nouvel-analyste")["status"] == "disabled"
    # Réactiver un compte jamais activé n'a pas de sens : il faut une nouvelle invitation.
    assert admin.patch(f"{USERS}/{created['user_id']}", json={"disabled": False}).status_code == 409
    renewed = admin.post(f"{USERS}/{created['user_id']}/invitation")
    assert renewed.status_code == 201
    assert activate(org, renewed.json()["token"]).status_code == 200


# ------------------------------------------------------------------ critère 4 : pas de coordinateur, pas d'autre organisation

def test_admin_ne_peut_pas_attribuer_coordinateur(admin):
    assert admin.post(USERS, json={"username": "faux-coord", "role": "coordinator"}).status_code == 422
    target = status_of(admin, "analyste-a")
    assert admin.patch(f"{USERS}/{target['user_id']}", json={"role": "coordinator"}).status_code == 422


def test_admin_ne_modifie_pas_son_propre_compte(admin):
    me = status_of(admin, "admin-a")
    for body in ({"role": "coordinator"}, {"role": "reader"}, {"disabled": True}):
        response = admin.patch(f"{USERS}/{me['user_id']}", json=body)
        assert response.status_code in (409, 422)
    assert admin.get(SESSION).json()["role"] == "org_admin"


def test_collaborateur_de_b_introuvable_depuis_a(org, org_b, admin):
    user_b = org_b.store.get_user_by_username("admin-b")
    for response in (
        admin.patch(f"{USERS}/{user_b.user_id}", json={"disabled": True}),
        admin.post(f"{USERS}/{user_b.user_id}/invitation"),
    ):
        assert response.status_code == 404
    assert org_b.login("admin-b", client=browser(org_b)).status_code == 204


def test_session_de_b_refusee_par_a(org, org_b):
    admin_b = as_admin(org_b, "admin-b")
    foreign = browser(org)
    foreign.cookies = admin_b.cookies
    assert foreign.get(USERS).status_code == 401
    assert foreign.post(USERS, json={"username": "intrus", "role": "reader"}).status_code == 401


@pytest.mark.parametrize("username", ["analyste-a", "lecteur-a"])
def test_seul_l_admin_gere_les_collaborateurs(org, username):
    user = as_admin(org, username)
    target = org.store.get_user_by_username("admin-a")
    assert user.get(USERS).status_code == 403
    assert user.post(USERS, json={"username": "intrus", "role": "reader"}).status_code == 403
    assert user.patch(f"{USERS}/{target.user_id}", json={"disabled": True}).status_code == 403
    assert user.post(f"{USERS}/{target.user_id}/invitation").status_code == 403


def test_sans_session_refuse(org):
    assert browser(org).get(USERS).status_code == 401
    assert browser(org).post(USERS, json={"username": "intrus", "role": "reader"}).status_code == 401


@pytest.mark.parametrize("user_id", ["inconnu", str(uuid.uuid4())])
def test_compte_inconnu(admin, user_id):
    assert admin.patch(f"{USERS}/{user_id}", json={"disabled": True}).status_code in (404, 422)


def test_corps_vide_ou_champ_inconnu(admin):
    target = status_of(admin, "analyste-a")
    assert admin.patch(f"{USERS}/{target['user_id']}", json={}).status_code == 422
    assert admin.patch(f"{USERS}/{target['user_id']}", json={"org_id": "x"}).status_code == 422
    assert admin.post(USERS, json={"username": "x-y-z", "role": "reader", "org_id": "x"}).status_code == 422
