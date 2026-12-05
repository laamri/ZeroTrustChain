"""US-009 : la matrice des rôles testée sur des routes de démonstration, avec le middleware partagé.

L'application de démonstration reprend des routes réelles du contrat (catalogue, publication,
gestion des utilisateurs) et ajoute deux routes de démonstration « connecteur » absentes du
contrat v1. Les droits attendus sont lus dans la matrice versionnée elle-même : le test ne
contient aucune copie des rôles.
"""
from __future__ import annotations

import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, Depends, FastAPI, Request
from fastapi.testclient import TestClient

from ztc_auth import (
    Principal,
    ProblemError,
    PublicKeyFile,
    RoleMatrix,
    ServiceTokenAuthenticator,
    current_principal,
    install_authz,
    require_same_org,
)
from ztc_auth.testing import FakeGateway

ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
ROLES = ("coordinator", "org_admin", "contributor", "reader")

# Routes de démonstration hors contrat : configuration du connecteur MISP/partage d'une organisation.
DEMO_OPERATIONS = [
    {"operation_id": "demoConfigureOwnConnector", "service": "demo", "method": "PUT",
     "path": "/api/v1/demo/connector", "roles": ["org_admin"]},
    {"operation_id": "demoConfigureConnector", "service": "demo", "method": "PUT",
     "path": "/api/v1/demo/organizations/{org_id}/connector", "roles": ["org_admin"]},
]


class DemoState:
    """Données de démonstration de deux organisations, sur un même service (pire cas)."""

    def __init__(self) -> None:
        self.users = {
            str(uuid.uuid4()): {"org_id": ORG_A, "role": "reader"},
            str(uuid.uuid4()): {"org_id": ORG_B, "role": "reader"},
        }
        self.connectors = {ORG_A: {"misp_url": "https://misp-a.local"}, ORG_B: {"misp_url": "https://misp-b.local"}}

    def user_of(self, org_id: str) -> str:
        return next(uid for uid, u in self.users.items() if u["org_id"] == org_id)


def build_demo_app(matrix: RoleMatrix, gateway: FakeGateway, state: DemoState, org_slug="org-a", org_id=ORG_A):
    app = FastAPI()
    services = ("sharing", "gateway", "demo")
    # Le service de démonstration accepte les jetons émis pour lui-même ; chaque service réel
    # n'accepte que son audience (install_service_authz).
    auth = {s: ServiceTokenAuthenticator(PublicKeyFile(gateway.public_key_file), service=s,
                                         org_slug=org_slug, org_id=org_id) for s in services}

    def authenticator(headers, cookies):
        return auth[headers.get("x-demo-audience", "sharing")](headers, cookies)

    install_authz(app, modes={s: "authorize" for s in services}, authenticator=authenticator, matrix=matrix,
                  public_paths=("/health",))

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/v1/sharing/catalog")
    def catalog(p: Principal = Depends(current_principal)):
        return {"org_id": p.org_id, "items": []}

    @app.post("/api/v1/sharing/drafts/{draft_id}/publish", status_code=202)
    def publish(draft_id: str, p: Principal = Depends(current_principal)):
        return {"draft_id": draft_id, "org_id": p.org_id}

    @app.post("/api/v1/auth/users", status_code=201)
    def create_user(body: dict = Body(...), p: Principal = Depends(current_principal)):
        # L'organisation du nouvel utilisateur est celle de la session, jamais celle du corps.
        uid = str(uuid.uuid4())
        state.users[uid] = {"org_id": p.org_id, "role": body.get("role", "reader")}
        return {"user_id": uid, "org_id": p.org_id}

    @app.patch("/api/v1/auth/users/{user_id}")
    def update_user(user_id: str, body: dict = Body(...), p: Principal = Depends(current_principal)):
        user = state.users.get(user_id)
        # Recherche bornée à l'organisation de la session : un utilisateur d'une autre organisation
        # est introuvable, quel que soit l'identifiant envoyé.
        if user is None or user["org_id"] != p.org_id:
            raise ProblemError("NOT_FOUND")
        user.update({k: v for k, v in body.items() if k in ("role", "disabled")})
        return {"user_id": user_id, "org_id": user["org_id"]}

    @app.put("/api/v1/demo/connector")
    def configure_own(request: Request, body: dict = Body(...), p: Principal = Depends(current_principal)):
        state.connectors[p.org_id] = {"misp_url": body["misp_url"]}
        return {"org_id": p.org_id}

    @app.put("/api/v1/demo/organizations/{org_id}/connector")
    def configure(org_id: str, body: dict = Body(...), p: Principal = Depends(current_principal)):
        require_same_org(p, org_id)
        state.connectors[org_id] = {"misp_url": body["misp_url"]}
        return {"org_id": org_id}

    return app


@pytest.fixture
def env(tmp_path):
    matrix = RoleMatrix.load().with_operations(DEMO_OPERATIONS)
    gw_a = FakeGateway(tmp_path / "gw-a", "org-a", ORG_A)
    gw_b = FakeGateway(tmp_path / "gw-b", "org-b", ORG_B)
    state = DemoState()
    client = TestClient(build_demo_app(matrix, gw_a, state))
    return matrix, gw_a, gw_b, state, client


def call(client, gw, role, method, path, service, body=None, extra_headers=None, **token_kw):
    headers = {**gw.headers(role, service, **token_kw), "X-Demo-Audience": service, **(extra_headers or {})}
    return client.request(method, path, json=body, headers=headers)


# Routes de démonstration et corps : la liste des rôles autorisés vient de la matrice.
DEMO_ROUTES = [
    ("listCatalog", "GET", "/api/v1/sharing/catalog", "sharing", None),
    ("publishDraft", "POST", f"/api/v1/sharing/drafts/{uuid.uuid4()}/publish", "sharing", None),
    ("createUser", "POST", "/api/v1/auth/users", "gateway", {"username": "nouvel-analyste", "role": "contributor"}),
    ("demoConfigureOwnConnector", "PUT", "/api/v1/demo/connector", "demo", {"misp_url": "https://misp.local"}),
]


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("operation_id,method,path,service,body", DEMO_ROUTES, ids=[r[0] for r in DEMO_ROUTES])
def test_matrice_appliquee_sur_les_routes_de_demonstration(env, role, operation_id, method, path, service, body):
    matrix, gw_a, _, _, client = env
    op = matrix.operation(operation_id)
    assert op.method == method and op.pattern.match(path.split("?")[0])
    r = call(client, gw_a, role, method, path, service, body)
    if op.allows(role):
        assert r.status_code < 300, r.text
    else:
        assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN", r.text


# ------------------------------------------------------------------ critère 1 : lecteur
def test_lecteur_consulte_mais_ne_publie_pas(env):
    _, gw_a, _, _, client = env
    r = call(client, gw_a, "reader", "GET", "/api/v1/sharing/catalog", "sharing")
    assert r.status_code == 200 and r.json()["org_id"] == ORG_A
    r = call(client, gw_a, "reader", "POST", f"/api/v1/sharing/drafts/{uuid.uuid4()}/publish", "sharing")
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"
    assert r.headers["content-type"].startswith("application/problem+json")


# ------------------------------------------------------------------ critère 2 : admin-org et autre organisation
def test_admin_org_ne_gere_pas_un_utilisateur_d_une_autre_organisation(env):
    _, gw_a, _, state, client = env
    user_b = state.user_of(ORG_B)
    r = call(client, gw_a, "org_admin", "PATCH", f"/api/v1/auth/users/{user_b}", "gateway", {"role": "org_admin"})
    assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"
    assert state.users[user_b]["role"] == "reader"
    # Même résultat en ajoutant des identifiants d'organisation dans la requête.
    r = call(client, gw_a, "org_admin", "PATCH", f"/api/v1/auth/users/{user_b}?org_id={ORG_B}", "gateway",
             {"role": "org_admin", "org_id": ORG_B}, {"X-Org-Id": ORG_B})
    assert r.status_code == 404 and state.users[user_b]["role"] == "reader"
    # Son propre utilisateur reste gérable.
    user_a = state.user_of(ORG_A)
    assert call(client, gw_a, "org_admin", "PATCH", f"/api/v1/auth/users/{user_a}", "gateway",
                {"role": "contributor"}).status_code == 200


def test_admin_org_ne_cree_pas_d_utilisateur_dans_une_autre_organisation(env):
    _, gw_a, _, state, client = env
    r = call(client, gw_a, "org_admin", "POST", "/api/v1/auth/users", "gateway",
             {"username": "intrus", "role": "org_admin", "org_id": ORG_B}, {"X-Org-Id": ORG_B})
    assert r.status_code == 201 and r.json()["org_id"] == ORG_A
    assert state.users[r.json()["user_id"]]["org_id"] == ORG_A


def test_admin_org_ne_configure_pas_le_connecteur_d_une_autre_organisation(env):
    _, gw_a, _, state, client = env
    before = dict(state.connectors[ORG_B])
    r = call(client, gw_a, "org_admin", "PUT", f"/api/v1/demo/organizations/{ORG_B}/connector", "demo",
             {"misp_url": "https://attaquant.local"})
    assert r.status_code == 403 and r.json()["code"] == "ACCESS_DENIED"
    # Route implicite : l'org_id du corps, d'un en-tête ou de la requête est ignoré.
    r = call(client, gw_a, "org_admin", "PUT", f"/api/v1/demo/connector?org_id={ORG_B}", "demo",
             {"misp_url": "https://attaquant.local", "org_id": ORG_B}, {"X-Org-Id": ORG_B})
    assert r.status_code == 200 and r.json()["org_id"] == ORG_A
    assert state.connectors[ORG_B] == before
    assert call(client, gw_a, "org_admin", "PUT", f"/api/v1/demo/organizations/{ORG_A}/connector", "demo",
                {"misp_url": "https://misp-a2.local"}).status_code == 200


def test_jeton_d_une_autre_organisation_refuse(env):
    _, gw_a, gw_b, state, client = env
    user_b = state.user_of(ORG_B)
    # Jeton authentique de la passerelle B présenté au service de A : clé différente.
    r = call(client, gw_b, "org_admin", "PATCH", f"/api/v1/auth/users/{user_b}", "gateway", {"role": "org_admin"})
    assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED"
    # Jeton signé par A mais annonçant l'organisation B (passerelle mal configurée ou compromise).
    r = call(client, gw_a, "org_admin", "PUT", "/api/v1/demo/connector", "demo", {"misp_url": "x"}, org_id=ORG_B)
    assert r.status_code == 403 and r.json()["code"] == "ACCESS_DENIED"
    assert state.users[user_b]["role"] == "reader"


# ------------------------------------------------------------------ critère 3 : refus par défaut
def test_route_protegee_sans_jeton_refusee(env):
    *_, client = env
    for method, path in (("GET", "/api/v1/sharing/catalog"), ("PUT", "/api/v1/demo/connector")):
        r = client.request(method, path, json={})
        assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED"


@pytest.mark.parametrize("role", ["superadmin", "", "ORG_ADMIN", "admin", None, ["org_admin"]])
def test_role_inconnu_refuse_par_defaut(env, role):
    _, gw_a, _, _, client = env
    token = gw_a.raw_token("sharing", role=role)
    r = client.get("/api/v1/sharing/catalog", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN"


def test_route_non_declaree_dans_le_contrat_refusee(env):
    _, gw_a, _, _, client = env
    r = call(client, gw_a, "org_admin", "GET", "/api/v1/sharing/admin-secret", "sharing")
    assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"
    r = call(client, gw_a, "org_admin", "DELETE", "/api/v1/sharing/catalog", "sharing")
    assert r.status_code == 404


@pytest.mark.parametrize("variant", ["autre-cle", "expire", "audience", "emetteur", "alg-none", "hs256-cle-publique",
                                     "type-session", "duree-excessive", "schema-basic"])
def test_jeton_de_service_falsifie_refuse(env, variant):
    _, gw_a, _, _, client = env
    now = int(time.time())
    if variant == "autre-cle":
        token = gw_a.raw_token("sharing", key=Ed25519PrivateKey.generate(), role="org_admin")
    elif variant == "expire":
        token = gw_a.raw_token("sharing", iat=now - 120, exp=now - 60)
    elif variant == "audience":
        token = gw_a.raw_token("cti")
    elif variant == "emetteur":
        token = gw_a.raw_token("sharing", iss="ztc-gateway:org-b")
    elif variant == "alg-none":
        token = jwt.encode({"aud": "ztc:sharing", "iss": "ztc-gateway:org-a", "sub": "x", "org_id": ORG_A,
                            "role": "org_admin", "iat": now, "exp": now + 60, "jti": "j", "typ": "service"},
                           None, algorithm="none")
    elif variant == "hs256-cle-publique":
        # Confusion d'algorithme : HMAC signé avec la clé publique (connue de tous les services).
        import base64
        pub = gw_a.public_key_file.read_bytes()
        header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=")
        import hashlib
        import hmac
        import json as _json
        payload = base64.urlsafe_b64encode(_json.dumps({
            "aud": "ztc:sharing", "iss": "ztc-gateway:org-a", "sub": "x", "org_id": ORG_A, "role": "org_admin",
            "iat": now, "exp": now + 60, "jti": "j", "typ": "service"}).encode()).rstrip(b"=")
        sig = base64.urlsafe_b64encode(hmac.new(pub, header + b"." + payload, hashlib.sha256).digest()).rstrip(b"=")
        token = (header + b"." + payload + b"." + sig).decode()
    elif variant == "type-session":
        token = gw_a.raw_token("sharing", typ="session")
    elif variant == "duree-excessive":
        token = gw_a.raw_token("sharing", iat=now, exp=now + 86_400)
    else:
        r = client.get("/api/v1/sharing/catalog", headers={"Authorization": "Basic YWRtaW46YWRtaW4="})
        assert r.status_code == 401
        return
    r = client.get("/api/v1/sharing/catalog", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED"


def test_cle_publique_absente_refus(tmp_path):
    matrix = RoleMatrix.load()
    app = FastAPI()
    auth = ServiceTokenAuthenticator(PublicKeyFile(tmp_path / "absente.pub"), service="sharing", org_slug="org-a",
                                     org_id=ORG_A)
    install_authz(app, modes={"sharing": "authorize"}, authenticator=auth, matrix=matrix)
    gw = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    r = TestClient(app).get("/api/v1/sharing/catalog", headers=gw.headers("reader", "sharing"))
    assert r.status_code == 401


def test_route_publique_et_route_reservee_aux_services(env):
    _, gw_a, _, _, client = env
    assert client.get("/health").status_code == 200
    matrix = env[0]
    app = FastAPI()
    install_authz(app, modes={"cti": "authorize"}, matrix=matrix,
                  authenticator=lambda h, c: Principal(user_id="u", org_id=ORG_A, role="org_admin"))
    # /internal/cti/filtered-events n'accepte que service:sharing : un utilisateur est refusé.
    r = TestClient(app).post("/internal/cti/filtered-events", json={})
    assert r.status_code == 401
