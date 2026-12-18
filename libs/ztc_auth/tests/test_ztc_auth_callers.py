"""Appels entre services (US-013) : seuls les appelants installés, de la même organisation,
avec un jeton court destiné à ce service et un rôle prévu par la matrice."""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from ztc_auth import (
    CallerTokenAuthenticator,
    PublicKeyFile,
    RoleMatrix,
    ServiceTokenAuthenticator,
    current_principal,
    install_authz,
)
from ztc_auth.service_tokens import caller_issuer_for
from ztc_auth.testing import FakeCaller, FakeGateway

ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
SUBMIT = "/internal/chain/transactions"


def make_app(tmp_path, service: str, allowed: tuple[str, ...]):
    keys = tmp_path / "callers"
    gw = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    app = FastAPI()
    install_authz(
        app, modes={service: "authorize"}, matrix=RoleMatrix.load(),
        authenticator=ServiceTokenAuthenticator(PublicKeyFile(gw.public_key_file), service=service, org_slug="org-a",
                                                org_id=ORG_A),
        service_authenticator=CallerTokenAuthenticator(keys, service=service, org_slug="org-a", org_id=ORG_A,
                                                       allowed_callers=allowed))

    @app.post(SUBMIT)
    @app.get(SUBMIT + "/{operation_id}")
    @app.post("/internal/cti/filtered-events")
    @app.get("/api/v1/chain/proofs/{publication_id}/versions/{version}")
    @app.get("/api/v1/chain/proofs/{publication_id}/history")
    @app.get("/api/v1/chain/organizations/{org_id}")
    @app.get("/api/v1/chain/network")
    def echo(request: Request):
        p = current_principal(request)
        return {"role": p.role, "org_id": p.org_id}

    return TestClient(app), keys, gw


@pytest.fixture
def env(tmp_path):
    client, keys, gw = make_app(tmp_path, "blockchain", ("sharing", "admin"))
    return client, keys, gw, FakeCaller(keys, "org-a", "sharing"), FakeCaller(keys, "org-a", "admin")


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("which,role", [(3, "service:sharing"), (4, "service:admin")])
def test_appelant_installe_accepte(env, which, role):
    client, caller = env[0], env[which]
    r = client.post(SUBMIT, headers=caller.headers("blockchain"))
    assert r.status_code == 200 and r.json() == {"role": role, "org_id": ORG_A}
    assert client.get(SUBMIT + "/op-1", headers=caller.headers("blockchain")).status_code == 200


def test_sans_jeton_refuse(env):
    assert env[0].post(SUBMIT).json()["code"] == "UNAUTHENTICATED"


def test_jeton_utilisateur_de_la_passerelle_refuse(env):
    client, _, gw = env[0], env[1], env[2]
    r = client.post(SUBMIT, headers=gw.headers("org_admin", "blockchain"))
    assert r.status_code == 401


def test_appelant_non_autorise_meme_avec_cle_installee(env):
    client, keys = env[0], env[1]
    cti = FakeCaller(keys, "org-a", "cti")  # clé déposée, mais cti n'est pas dans allowed_callers
    assert client.post(SUBMIT, headers=cti.headers("blockchain")).status_code == 401


@pytest.mark.parametrize("variant", ["autre-cle", "autre-org", "autre-service", "typ-passerelle", "role-usurpe",
                                     "duree-trop-longue", "expire", "kid-inconnu", "alg-none"])
def test_jeton_d_appel_falsifie_refuse(env, variant):
    client, sharing = env[0], env[3]
    now = int(time.time())
    token = {
        "autre-cle": lambda: sharing.raw_token("blockchain", key=Ed25519PrivateKey.generate()),
        "autre-org": lambda: sharing.raw_token("blockchain", iss=caller_issuer_for("org-b", "sharing")),
        "autre-service": lambda: sharing.raw_token("cti"),
        "typ-passerelle": lambda: sharing.raw_token("blockchain", typ="service"),
        "role-usurpe": lambda: sharing.raw_token("blockchain", role="service:admin"),
        "duree-trop-longue": lambda: sharing.raw_token("blockchain", iat=now, exp=now + 3600),
        "expire": lambda: sharing.raw_token("blockchain", iat=now - 120, exp=now - 60),
        "kid-inconnu": lambda: sharing.raw_token("blockchain", kid="ghost"),
        "alg-none": lambda: "eyJhbGciOiJub25lIiwia2lkIjoic2hhcmluZyJ9.e30.",
    }[variant]()
    assert client.post(SUBMIT, headers=bearer(token)).status_code == 401


def test_role_d_appelant_hors_matrice_refuse(tmp_path):
    # /internal/cti/filtered-events n'accepte que service:sharing : admin est authentifié mais refusé.
    client, keys, _ = make_app(tmp_path, "cti", ("admin", "sharing"))
    admin, sharing = FakeCaller(keys, "org-a", "admin"), FakeCaller(keys, "org-a", "sharing")
    assert client.post("/internal/cti/filtered-events", headers=admin.headers("cti")).json()["code"] == "ROLE_FORBIDDEN"
    assert client.post("/internal/cti/filtered-events", headers=sharing.headers("cti")).status_code == 200


def test_mixed_read_accepts_gateway_user_and_explicit_sharing_caller(env):
    client, _, gateway, sharing, admin = env
    pub = "0x" + "ab" * 32
    for target in (f"/api/v1/chain/proofs/{pub}/versions/1", f"/api/v1/chain/proofs/{pub}/history"):
        assert client.get(target, headers=gateway.headers("reader", "blockchain")).status_code == 200
        assert client.get(target, headers=sharing.headers("blockchain")).status_code == 200
        assert client.get(target, headers=admin.headers("blockchain")).status_code == 403
        assert client.get(target, headers=gateway.headers("coordinator", "blockchain")).status_code == 403


def test_mixed_service_wildcard_applies_only_to_authenticated_services(env):
    client, _, gateway, sharing, admin = env
    target = "/api/v1/chain/organizations/0x" + "ab" * 32
    for caller in (sharing, admin):
        assert client.get(target, headers=caller.headers("blockchain")).status_code == 200
    assert client.get(target).status_code == 401
    assert client.get(target, headers=gateway.headers("coordinator", "blockchain")).status_code == 403


@pytest.mark.parametrize("variant", ["key", "organization", "audience", "expired", "role"])
def test_mixed_read_still_refuses_forged_or_crossed_caller_tokens(env, variant):
    client, _, _, sharing, _ = env
    changes = {"key": {"key": Ed25519PrivateKey.generate()}, "organization": {"iss": caller_issuer_for("org-b", "sharing")},
               "audience": {"aud": "ztc:cti"}, "expired": {"iat": int(time.time()) - 120, "exp": int(time.time()) - 60},
               "role": {"role": "service:admin"}}[variant]
    target = "/api/v1/chain/proofs/0x" + "ab" * 32 + "/versions/1"
    assert client.get(target, headers=bearer(sharing.raw_token("blockchain", **changes))).status_code == 401


def test_human_only_route_does_not_gain_service_access(env):
    client, _, gateway, sharing, _ = env
    assert client.get("/api/v1/chain/network", headers=sharing.headers("blockchain")).status_code == 401
    assert client.get("/api/v1/chain/network", headers=gateway.headers("reader", "blockchain")).status_code == 200
