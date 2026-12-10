"""SCRUM-36 / US-028 : requêtes d'échange signées (Ed25519, CTI-SHARE/v1) et anti-rejeu persistant."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from ztc_auth import ProblemError
from ztc_auth.exchange import (
    ExchangeAuthenticator,
    NonceStore,
    current_exchange_caller,
    install_exchange_auth,
    sign_headers,
    signing_string,
)

CHAIN = 1337
ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
ORG_C = "0x2e93efe371700d0a2e2a35b579c9885c438d9d9a52c919e15a9181f4cb39b8e5"
KID_B = "org-b-sig-2026-01"
TARGET = "/exchange/v1/publications/0x" + "0e" * 32 + "/versions/1/package"
NOW = datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc)


class Keys:
    def __init__(self) -> None:
        self.keys: dict = {}
        self.down = False

    def key(self, org_id, kid, now):
        if self.down:
            raise ConnectionError("annuaire http://user:pass@dir down")
        return self.keys.get((org_id, kid))


class Registry:
    def __init__(self) -> None:
        self.statuses = {ORG_B: "active", ORG_C: "active"}
        self.down = False

    def status(self, org_id):
        if self.down:
            raise ConnectionError("rpc down")
        if org_id not in self.statuses:
            raise ProblemError("NOT_FOUND")
        return self.statuses[org_id]


@pytest.fixture
def env(tmp_path):
    b, c = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys, registry = Keys(), Registry()
    keys.keys[(ORG_B, KID_B)] = b.public_key()
    keys.keys[(ORG_C, "org-c-sig-2026-01")] = c.public_key()
    clock = {"now": NOW}

    def make(path=tmp_path / "nonces.sqlite3", self_org=ORG_A, chain=CHAIN):
        return ExchangeAuthenticator(chain_id=chain, self_org_id=self_org, keys=keys, registry=registry,
                                     nonces=NonceStore(path), clock=lambda: clock["now"])
    return {"b": b, "c": c, "keys": keys, "registry": registry, "clock": clock, "make": make, "tmp": tmp_path}


def signed(key, *, org=ORG_B, kid=KID_B, recipient=ORG_A, method="GET", target=TARGET, body=b"", chain=CHAIN,
           now=NOW, nonce=None):
    return sign_headers(key, chain_id=chain, org_id=org, kid=kid, recipient_org_id=recipient, method=method,
                        target=target, body=body, now=now, nonce=nonce)


def code(fn):
    with pytest.raises(ProblemError) as exc:
        fn()
    return exc.value.code


# ------------------------------------------------------------------ vecteurs croisés du contrat
def vectors():
    for parent in Path(__file__).resolve().parents:
        p = parent / "Docs/contracts/v1/crypto/vectors/request-signing-v1.json"
        if p.is_file():
            return json.loads(p.read_text("utf-8"))
    return None


def test_vecteur_du_contrat_reproduit_et_verifie(tmp_path):
    v = vectors()
    if v is None:
        pytest.skip("vecteurs du contrat absents (image de service)")
    req = v["request"]
    b = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v["keys"]["B"]["seed_hex_TEST_ONLY"]))
    public = b.public_key().public_bytes_raw()
    assert base64.urlsafe_b64encode(public).rstrip(b"=").decode() == v["keys"]["B"]["public_key"]
    headers = sign_headers(b, chain_id=req["chain_id"], org_id=req["org_id"], kid=req["kid"],
                           recipient_org_id=req["recipient_org_id"], method=req["method"], target=req["target"],
                           body=req["body"].encode(), now=datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc),
                           nonce=req["nonce"])
    assert headers == v["headers"]  # Ed25519 déterministe : en-têtes identiques au vecteur
    assert signing_string(chain_id=req["chain_id"], org_id=req["org_id"], kid=req["kid"],
                          recipient_org_id=req["recipient_org_id"], method=req["method"], target=req["target"],
                          content_sha256=headers["CTI-Share-Content-SHA256"], date=req["date"],
                          nonce=req["nonce"]).decode() == v["signing_string"]
    keys, registry = Keys(), Registry()
    keys.keys[(req["org_id"], req["kid"])] = b.public_key()
    auth = ExchangeAuthenticator(chain_id=req["chain_id"], self_org_id=req["recipient_org_id"], keys=keys,
                                 registry=registry, nonces=NonceStore(tmp_path / "n.sqlite3"),
                                 clock=lambda: datetime(2026, 12, 2, 15, 0, 30, tzinfo=timezone.utc))
    assert auth.verify("GET", req["target"], v["headers"], b"").org_id == ORG_B
    # Cas négatifs du contrat portant sur la chaîne signée
    for case in v["negative_cases"][:3]:
        change = case["change"]
        other = ExchangeAuthenticator(
            chain_id=change.get("chain_id", req["chain_id"]),
            self_org_id=change.get("recipient_org_id", req["recipient_org_id"]), keys=keys, registry=registry,
            nonces=NonceStore(tmp_path / f"{case['id']}.sqlite3"),
            clock=lambda: datetime(2026, 12, 2, 15, 0, 0, tzinfo=timezone.utc))
        assert code(lambda: other.verify("GET", change.get("target", req["target"]), v["headers"], b"")) \
            == case["expect"], case["id"]


# ------------------------------------------------------------------ CA1 : requête fraîche attribuée à B
def test_requete_fraiche_attribuee_a_b(env):
    auth = env["make"]()
    caller = auth.verify("GET", TARGET, signed(env["b"]), b"")
    assert caller.org_id == ORG_B and caller.kid == KID_B


def test_corps_post_signe(env):
    auth = env["make"]()
    body = b'{"x":1}'
    assert auth.verify("POST", TARGET, signed(env["b"], method="POST", body=body), body).org_id == ORG_B


# ------------------------------------------------------------------ CA2 : rejeu, y compris après redémarrage
def test_rejeu_refuse(env):
    auth = env["make"]()
    h = signed(env["b"])
    auth.verify("GET", TARGET, h, b"")
    assert code(lambda: auth.verify("GET", TARGET, h, b"")) == "REPLAY_DETECTED"


def test_rejeu_refuse_apres_redemarrage(env):
    h = signed(env["b"])
    env["make"]().verify("GET", TARGET, h, b"")
    restarted = env["make"]()  # nouvelle instance, même fichier SQLite
    assert code(lambda: restarted.verify("GET", TARGET, h, b"")) == "REPLAY_DETECTED"


def test_nonce_expire_puis_date_hors_fenetre(env):
    auth = env["make"]()
    h = signed(env["b"])
    auth.verify("GET", TARGET, h, b"")
    env["clock"]["now"] = NOW + timedelta(seconds=700)
    # Le nonce n'est plus retenu, mais la date est périmée : la requête reste refusée.
    assert code(lambda: auth.verify("GET", TARGET, h, b"")) == "CLOCK_SKEW"


def test_meme_nonce_pour_une_autre_organisation_independant(env):
    auth = env["make"]()
    nonce = "AAECAwQFBgcICQoLDA0ODw"
    auth.verify("GET", TARGET, signed(env["b"], nonce=nonce), b"")
    h = signed(env["c"], org=ORG_C, kid="org-c-sig-2026-01", nonce=nonce)
    assert auth.verify("GET", TARGET, h, b"").org_id == ORG_C


def test_signature_invalide_ne_consomme_pas_le_nonce(env):
    """Un tiers ne peut pas « brûler » le nonce d'un autre : le contrôle de rejeu suit la signature."""
    auth = env["make"]()
    h = signed(env["b"])
    forged = dict(h, **{"CTI-Share-Signature": signed(env["c"], nonce=h["CTI-Share-Nonce"])["CTI-Share-Signature"]})
    assert code(lambda: auth.verify("GET", TARGET, forged, b"")) == "SIGNATURE_INVALID"
    assert auth.verify("GET", TARGET, h, b"").org_id == ORG_B


# ------------------------------------------------------------------ CA3 : altérations
def test_corps_modifie(env):
    auth = env["make"]()
    h = signed(env["b"], method="POST", body=b"a")
    assert code(lambda: auth.verify("POST", TARGET, h, b"b")) == "SIGNATURE_INVALID"


def test_corps_et_empreinte_modifies(env):
    import hashlib
    auth = env["make"]()
    h = signed(env["b"], method="POST", body=b"a")
    h["CTI-Share-Content-SHA256"] = hashlib.sha256(b"b").hexdigest()
    assert code(lambda: auth.verify("POST", TARGET, h, b"b")) == "SIGNATURE_INVALID"


def test_cible_modifiee(env):
    auth = env["make"]()
    assert code(lambda: auth.verify("GET", TARGET.replace("/1/", "/2/"), signed(env["b"]), b"")) == "SIGNATURE_INVALID"


def test_methode_modifiee(env):
    auth = env["make"]()
    assert code(lambda: auth.verify("DELETE", TARGET, signed(env["b"]), b"")) == "SIGNATURE_INVALID"


def test_destinataire_different(env):
    auth = env["make"](self_org=ORG_C)
    assert code(lambda: auth.verify("GET", TARGET, signed(env["b"]), b"")) == "SIGNATURE_INVALID"


def test_autre_chaine(env):
    auth = env["make"](chain=2018)
    assert code(lambda: auth.verify("GET", TARGET, signed(env["b"]), b"")) == "SIGNATURE_INVALID"


# ------------------------------------------------------------------ CA4 : refus
def test_date_perimee(env):
    auth = env["make"]()
    assert code(lambda: auth.verify("GET", TARGET, signed(env["b"], now=NOW - timedelta(seconds=121)), b"")) \
        == "CLOCK_SKEW"
    assert code(lambda: auth.verify("GET", TARGET, signed(env["b"], now=NOW + timedelta(minutes=10)), b"")) \
        == "CLOCK_SKEW"


def test_membre_suspendu(env):
    env["registry"].statuses[ORG_B] = "suspended"
    assert code(lambda: env["make"]().verify("GET", TARGET, signed(env["b"]), b"")) == "ORG_NOT_ACTIVE"


def test_membre_inconnu_du_registre(env):
    del env["registry"].statuses[ORG_B]
    assert code(lambda: env["make"]().verify("GET", TARGET, signed(env["b"]), b"")) == "ORG_NOT_ACTIVE"


def test_signature_par_une_autre_cle(env):
    h = signed(env["c"])  # C signe en se présentant comme B
    assert code(lambda: env["make"]().verify("GET", TARGET, h, b"")) == "SIGNATURE_INVALID"


def test_cle_inconnue_ou_revoquee(env):
    h = signed(env["b"], kid="org-b-sig-2025-01")
    assert code(lambda: env["make"]().verify("GET", TARGET, h, b"")) == "SIGNATURE_INVALID"


def test_registre_indisponible(env):
    env["registry"].down = True
    assert code(lambda: env["make"]().verify("GET", TARGET, signed(env["b"]), b"")) == "CHAIN_UNREACHABLE"


def test_annuaire_indisponible(env):
    env["keys"].down = True
    assert code(lambda: env["make"]().verify("GET", TARGET, signed(env["b"]), b"")) == "CHAIN_UNREACHABLE"


@pytest.mark.parametrize("header,value", [
    ("CTI-Share-Org", "0xABC"), ("CTI-Share-Kid", "KID"), ("CTI-Share-Date", "2026-12-02 15:00:00"),
    ("CTI-Share-Nonce", "court"), ("CTI-Share-Signature", "x" * 86), ("CTI-Share-Content-SHA256", "zz"),
    ("CTI-Share-Nonce", "AAECAwQFBgcICQoLDA0ODx"),  # base64url non canonique
])
def test_entetes_malformes(env, header, value):
    h = dict(signed(env["b"]), **{header: value})
    assert code(lambda: env["make"]().verify("GET", TARGET, h, b"")) in {"UNAUTHENTICATED", "SIGNATURE_INVALID"}


def test_entete_manquant(env):
    h = signed(env["b"])
    del h["CTI-Share-Signature"]
    assert code(lambda: env["make"]().verify("GET", TARGET, h, b"")) == "UNAUTHENTICATED"


def test_client_refuse_les_champs_dangereux():
    k = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError):
        signed(k, target="https://org-a.example/exchange/v1/x")
    with pytest.raises(ValueError):
        signed(k, target="/exchange/v1/x\nGET")
    with pytest.raises(ValueError):
        signed(k, recipient="0xabc")


def test_retention_trop_courte_refusee(tmp_path):
    with pytest.raises(ValueError):
        ExchangeAuthenticator(chain_id=CHAIN, self_org_id=ORG_A, keys=Keys(), registry=Registry(),
                              nonces=NonceStore(tmp_path / "n.sqlite3", retention_s=60))


# ------------------------------------------------------------------ middleware
@pytest.fixture
def app_client(env):
    app = FastAPI()
    install_exchange_auth(app, env["make"]())

    @app.get("/exchange/v1/publications/{pub}/versions/{version}/package")
    def package(pub: str, version: str, request: Request):
        return {"caller": current_exchange_caller(request).org_id}

    @app.get("/autre")
    def autre():
        return {"ok": True}

    with TestClient(app) as client:
        yield client


def test_middleware_attribue_la_requete(app_client, env):
    r = app_client.get(TARGET, headers=signed(env["b"]))
    assert r.status_code == 200 and r.json() == {"caller": ORG_B}


def test_middleware_erreur_generique_sans_reveler_le_paquet(app_client, env):
    unknown = "/exchange/v1/publications/0x" + "ff" * 32 + "/versions/9/package"
    r1 = app_client.get(TARGET, headers=signed(env["c"]))            # mauvaise clé, paquet existant
    r2 = app_client.get(unknown, headers=signed(env["c"], target=unknown))  # mauvaise clé, paquet inconnu
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["code"] == r2.json()["code"] == "SIGNATURE_INVALID"
    assert r1.json().get("detail") == r2.json().get("detail") and r1.json()["title"] == r2.json()["title"]
    assert "0e0e0e" not in r1.json().get("detail", "") and "ffffff" not in r2.json().get("detail", "")


def test_middleware_query_signee(app_client, env):
    target = TARGET + "?format=cti1"
    assert app_client.get(target, headers=signed(env["b"], target=target)).status_code == 200
    assert app_client.get(target, headers=signed(env["b"])).status_code == 401


def test_middleware_ne_touche_pas_les_autres_routes(app_client):
    assert app_client.get("/autre").status_code == 200
    assert app_client.get(TARGET).status_code == 401


# ------------------------------------------------------------------ US-029 : délégation à l'authentification d'échange
def test_prefixe_delegue_laisse_passer_seulement_ce_prefixe():
    from ztc_auth.matrix import RoleMatrix
    from ztc_auth.middleware import AuthzMiddleware
    from ztc_auth.problems import STATUS

    assert STATUS["PACKAGE_UNAVAILABLE"] == 410 and STATUS["PRODUCER_UNAVAILABLE"] == 503
    with pytest.raises(ValueError):
        AuthzMiddleware(FastAPI(), matrix=RoleMatrix.load(), modes={"sharing": "authorize"},
                        authenticator=lambda h, c: None, delegated_prefixes=("",))
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["path"])
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    def refuse(headers, cookies):
        raise ProblemError("UNAUTHENTICATED")

    middleware = AuthzMiddleware(inner, matrix=RoleMatrix.load(), modes={"sharing": "authorize"},
                                 authenticator=refuse, delegated_prefixes=("/exchange/v1",))
    client = TestClient(middleware)
    assert client.get("/exchange/v1/publications/x/versions/1/package").status_code == 204
    assert client.get("/exchange/v1x/autre").status_code == 404  # préfixe exact, pas une sous-chaîne
    assert client.get("/api/v1/sharing/drafts/3f2b8c1e-5d4a-4b6c-9e8f-7a6b5c4d3e2f").status_code == 401
    assert seen == ["/exchange/v1/publications/x/versions/1/package"]
