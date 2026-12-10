"""US-009 : session → passerelle → jeton de service → service qui applique la matrice.

Les services de démonstration utilisent le vrai middleware partagé et la vraie matrice ; la
passerelle les joint par un transport en mémoire (pas de réseau).
"""
from __future__ import annotations

import uuid
from dataclasses import replace

import httpx
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from ztc_auth import Principal, PublicKeyFile, ServiceTokenAuthenticator, current_principal, install_authz
from ztc_auth.testing import FakeGateway

from app.sessions import COOKIE_NAME
from conftest import ORG_A_ID, ORG_B_ID, Org, make_settings

SERVICES = {"sharing": "http://sharing-org-a:8002", "cti": "http://cti-org-a:8001"}


def demo_service(service: str, public_key_file, seen: list):
    """Service métier minimal protégé comme un vrai service (mode authorize, son audience)."""
    app = FastAPI()
    auth = ServiceTokenAuthenticator(PublicKeyFile(public_key_file), service=service, org_slug="org-a", org_id=ORG_A_ID)
    install_authz(app, modes={service: "authorize"}, authenticator=auth)

    def record(request: Request, p: Principal) -> dict:
        seen.append({"headers": dict(request.headers), "principal": p, "query": dict(request.query_params)})
        return {"service": service, "org_id": p.org_id, "role": p.role, "user_id": p.user_id}

    @app.get("/api/v1/sharing/catalog")
    def catalog(request: Request, p: Principal = Depends(current_principal)):
        return record(request, p)

    @app.post("/api/v1/sharing/drafts/{draft_id}/publish", status_code=202)
    def publish(draft_id: str, request: Request, p: Principal = Depends(current_principal)):
        return record(request, p)

    @app.get("/api/v1/sharing/encryption-key")
    def own_key(request: Request, p: Principal = Depends(current_principal)):
        return record(request, p)

    @app.post("/api/v1/sharing/encryption-key", status_code=201)
    def declare_key(request: Request, p: Principal = Depends(current_principal)):
        return record(request, p)

    @app.post("/api/v1/cti/events", status_code=201)
    def create_event(request: Request, p: Principal = Depends(current_principal)):
        return record(request, p)

    return app


class Router(httpx.AsyncBaseTransport):
    def __init__(self, apps: dict[str, FastAPI]) -> None:
        self.transports = {host: httpx.ASGITransport(app=app) for host, app in apps.items()}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        transport = self.transports.get(request.url.host)
        if transport is None:
            raise httpx.ConnectError("hôte injoignable", request=request)
        return await transport.handle_async_request(request)


class RelayOrg(Org):
    def __init__(self, settings, seen):
        pub = settings.data_dir / "pub"
        settings = replace(settings, public_key_dir=pub, upstreams=dict(SERVICES))
        key_file = pub / "service-token-ed25519.pub"
        router = Router({
            "sharing-org-a": demo_service("sharing", key_file, seen),
            "cti-org-a": demo_service("cti", key_file, seen),
        })
        self.settings = settings
        from app.main import create_app
        self.app = create_app(settings, upstream_transport=router)
        self.client = TestClient(self.app, base_url="https://org-a.localhost")
        self.passwords = {}


@pytest.fixture
def seen():
    return []


@pytest.fixture
def relay(tmp_path, seen):
    o = RelayOrg(make_settings(tmp_path / "org-a"), seen)
    for name, role in (("admin-a", "org_admin"), ("analyste-a", "contributor"), ("lecteur-a", "reader")):
        o.add_user(name, role)
    with o.client:
        yield o


PUBLISH = f"/api/v1/sharing/drafts/{uuid.uuid4()}/publish"


def test_cle_publique_publiee_pour_les_services(relay):
    assert (relay.settings.public_key_dir / "service-token-ed25519.pub").read_bytes().startswith(b"-----BEGIN PUBLIC KEY")
    # La clé privée reste dans le volume de la passerelle.
    assert not any("PRIVATE" in p.read_text() for p in relay.settings.public_key_dir.iterdir())


def test_lecteur_consulte_mais_le_service_refuse_la_publication(relay, seen):
    relay.login("lecteur-a")
    r = relay.client.get("/api/v1/sharing/catalog")
    assert r.status_code == 200 and r.json()["role"] == "reader" and r.json()["org_id"] == ORG_A_ID
    r = relay.client.post(PUBLISH, json={})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"
    # Le refus vient du service (la passerelle relaie, le service applique ses x-roles).
    assert r.json()["instance"] == PUBLISH and len(seen) == 1
    assert relay.client.post("/api/v1/cti/events", json={}).status_code == 403


@pytest.mark.parametrize("user,role", [("analyste-a", "contributor"), ("admin-a", "org_admin")])
def test_publication_autorisee_pour_contributeur_et_admin(relay, seen, user, role):
    relay.login(user)
    r = relay.client.post(PUBLISH, json={})
    assert r.status_code == 202, r.text
    session = relay.client.get("/api/v1/auth/session").json()
    assert r.json() == {"service": "sharing", "org_id": ORG_A_ID, "role": role, "user_id": session["user_id"]}


def test_identite_du_service_ne_vient_jamais_du_client(relay, seen, tmp_path):
    relay.login("lecteur-a")
    forged = FakeGateway(tmp_path / "pirate", "org-a", ORG_A_ID).token("org_admin", "sharing")
    r = relay.client.post(PUBLISH + f"?org_id={ORG_B_ID}&role=org_admin", json={"org_id": ORG_B_ID},
                          headers={"Authorization": f"Bearer {forged}", "X-Org-Id": ORG_B_ID, "X-Role": "org_admin",
                                   "X-User-Id": str(uuid.uuid4())})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"
    relay.client.get("/api/v1/sharing/catalog", headers={"Authorization": f"Bearer {forged}", "X-Org-Id": ORG_B_ID})
    received = seen[-1]["headers"]
    assert received["authorization"] != f"Bearer {forged}"
    assert "cookie" not in received and "x-org-id" not in received and "x-role" not in received
    assert seen[-1]["principal"].org_id == ORG_A_ID and seen[-1]["principal"].role == "reader"


def test_sans_session_refuse_avant_tout_relais(relay, seen):
    r = relay.client.get("/api/v1/sharing/catalog")
    assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED" and seen == []


def test_apres_deconnexion_plus_aucun_relais(relay, seen):
    relay.login("analyste-a")
    token = relay.client.cookies.get(COOKIE_NAME)
    relay.client.post("/api/v1/auth/logout")
    relay.client.cookies.set(COOKIE_NAME, token)
    assert relay.client.post(PUBLISH, json={}).status_code == 401 and seen == []


def test_gestion_des_utilisateurs_reservee_a_l_admin_org(relay):
    relay.login("lecteur-a")
    r = relay.client.post("/api/v1/auth/users", json={"username": "x", "role": "reader"})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"
    relay.login("analyste-a")
    assert relay.client.patch(f"/api/v1/auth/users/{uuid.uuid4()}", json={"role": "org_admin"}).status_code == 403
    relay.login("admin-a")
    # Autorisé par la matrice ; route livrée par US-016 : l'identifiant trop court est refusé par validation.
    r = relay.client.post("/api/v1/auth/users", json={"username": "x", "role": "reader"})
    assert r.status_code == 422 and r.json()["code"] == "VALIDATION_FAILED"


def test_admin_org_d_une_organisation_refuse_par_la_passerelle_d_une_autre(relay, tmp_path):
    relay.login("admin-a")
    other = Org(make_settings(tmp_path / "org-b", org_slug="org-b", org_id=ORG_B_ID, org_name="Organisation B"))
    with other.client:
        other.client.cookies.set(COOKIE_NAME, relay.client.cookies.get(COOKIE_NAME))
        for method, path in (("GET", "/api/v1/auth/session"), ("POST", "/api/v1/auth/users"),
                             ("PATCH", f"/api/v1/auth/users/{uuid.uuid4()}"), ("GET", "/api/v1/sharing/catalog")):
            r = other.client.request(method, path, json={"username": "x", "role": "reader"})
            assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED", (method, path)


def test_routes_inconnues_refusees(relay):
    relay.login("admin-a")
    for path in ("/api/v1/sharing/inconnue", "/api/v1/inconnu/x", "/api/v1/admin/membership-requests/x",
                 "/internal/cti/filtered-events", "/api/v1/chain/proofs/0x01/history/extra"):
        assert relay.client.get(path).status_code == 404, path


def test_service_injoignable(relay):
    relay.login("lecteur-a")
    r = relay.client.get(f"/api/v1/chain/proofs/{'0x' + '00' * 32}/history")  # blockchain non configuré ici
    assert r.status_code == 404
    relay.app.state.settings.upstreams["cti"] = "http://cti-arrete:8001"
    r = relay.client.get("/api/v1/cti/events")
    assert r.status_code == 500 and r.json()["code"] == "INTERNAL"


# ------------------------------------------------------------------ US-020 : délégation vers l'annuaire
def delegation_claims(relay, token):
    import jwt
    from cryptography.hazmat.primitives import serialization
    pub = serialization.load_pem_public_key((relay.settings.public_key_dir / "service-token-ed25519.pub").read_bytes())
    return jwt.decode(token, pub, algorithms=["EdDSA"], audience="ztc:admin")


def test_delegation_admin_uniquement_pour_la_publication_de_cle(relay, seen):
    relay.login("admin-a")
    r = relay.client.post("/api/v1/sharing/encryption-key", headers={"Idempotency-Key": str(uuid.uuid4()),
                                                                      "X-ZTC-Admin-Delegation": "forged-token"})
    assert r.status_code == 201, r.text
    token = seen[-1]["headers"]["x-ztc-admin-delegation"]
    assert token != "forged-token"
    claims = delegation_claims(relay, token)
    assert claims["iss"] == "ztc-gateway:org-a" and claims["typ"] == "service"
    assert claims["role"] == "org_admin" and claims["org_id"] == ORG_A_ID
    # Le jeton du service visé reste distinct (aud=ztc:sharing).
    assert seen[-1]["headers"]["authorization"] != f"Bearer {token}"
    for path in ("/api/v1/sharing/encryption-key", "/api/v1/sharing/catalog"):
        relay.client.get(path, headers={"X-ZTC-Admin-Delegation": "forged-token"})
        assert "x-ztc-admin-delegation" not in seen[-1]["headers"], path


def test_publication_de_cle_refusee_aux_non_admins(relay, seen):
    relay.login("analyste-a")
    r = relay.client.post("/api/v1/sharing/encryption-key", headers={"Idempotency-Key": str(uuid.uuid4())})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"
    # Le service applique la matrice ; le jeton de délégation émis porte le rôle réel, refusé par l'annuaire.
    assert all(json_role(s) != "org_admin" for s in seen)


def json_role(entry):
    return entry["principal"].role
