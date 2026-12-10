"""Tests US-030 : catalogue des publications accessibles à mon organisation.

Index (US-027) et registre (US-025) simulés ; routes, rôles et filtrage réels. L'organisation du service est
A ; on joue tour à tour A destinataire (catalogue de A) et les publications de B, C, D.
"""
from __future__ import annotations

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from ztc_auth import CallerTokenIssuer, ProblemError
from ztc_auth.testing import FakeGateway

from app import catalog, exchange, main
from app.directory import DirectoryUnavailable, RecipientRejected
from tests.test_drafts import ORG_A, ORG_B, ORG_C, ORG_D, ROOT

TX = "0x" + "ab" * 32


def pub(n: int) -> str:
    return "0x" + f"{n:02x}" * 32


class Chain:
    """Index (candidats) + registre (preuves courantes)."""

    def __init__(self):
        self.proofs, self.index, self.degraded = {}, [], False
        self.index_down, self.proofs_down, self.proof_reads = False, set(), 0

    def add(self, n, *, author=ORG_B, recipients=(ORG_A,), status="active", version=1, block=10, indexed=True):
        p = pub(n)
        self.proofs[(p, version)] = {
            "publication_id": p, "version": version, "previous_version": None if version == 1 else version - 1,
            "author_org_id": author, "author_account": "0x" + "1" * 40, "ciphertext_hash": "0x" + "e" * 64,
            "recipients": list(recipients), "status": status,
            "tx": {"tx_hash": TX, "block_number": block, "confirmed_at": "2026-12-10T12:00:00Z"},
            "recorded_at": "2026-12-10T12:00:00Z"}
        if indexed:
            self.index.append({"publication_id": p, "version": version, "author_org_id": author, "block_number": block})
            self.index.sort(key=lambda r: r["block_number"], reverse=True)
        return p

    def candidates(self, recipient):
        assert recipient == ORG_A  # toujours l'organisation du service, jamais un paramètre client
        if self.index_down:
            raise ProblemError("CHAIN_UNREACHABLE")
        return {"items": list(self.index), "index": {"degraded": self.degraded, "checkpoint": 99}}

    def proof(self, publication_id, version):
        self.proof_reads += 1
        if publication_id in self.proofs_down or "all" in self.proofs_down:
            raise ProblemError("CHAIN_UNREACHABLE")
        if (publication_id, version) not in self.proofs:
            raise ProblemError("NOT_FOUND")
        return self.proofs[(publication_id, version)]

    def status(self, org_id):
        return "active"


class Directory:
    def __init__(self):
        self.down = False

    def entry(self, org_id):
        if self.down:
            raise DirectoryUnavailable("injoignable")
        if org_id == ORG_D:
            raise RecipientRejected("absente")
        return {"org_id": org_id, "display_name": f"Organisation {org_id[2].upper()}", "status": "active"}


@pytest.fixture
def app(monkeypatch, tmp_path):
    gateway = FakeGateway(tmp_path / "gw", "org-a", ORG_A)
    monkeypatch.setenv("GATEWAY_PUBLIC_KEY_FILE", str(gateway.public_key_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ORG_SLUG", "org-a")
    monkeypatch.setenv("ORG_ID", ORG_A)
    if ROOT and (ROOT / "Docs/contracts/v1/role-matrix.v1.json").exists():  # image : variable déjà définie
        monkeypatch.setenv("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs/contracts/v1/role-matrix.v1.json"))
    application = main.create_app(directory=Directory(), chain=Chain())
    application.state.gateway = gateway
    return application


@pytest.fixture
def client(app):
    return TestClient(app, raise_server_exceptions=False)


def get(app, client, url, role="reader", **params):
    return client.get(url, params=params or None, headers=app.state.gateway.headers(role, "sharing"))


def entry_url(p, v=1):
    return f"{main.CATALOG_PATH}/{p}/versions/{v}"


# ------------------------------------------------------------------ CA1 : B trouve et ouvre
@pytest.mark.parametrize("role", ["reader", "contributor", "org_admin"])
def test_destinataire_trouve_une_publication_active_et_ouvre_sa_fiche(app, client, role):
    p = app.state.chain.add(1, author=ORG_B, recipients=(ORG_A, ORG_C))
    r = get(app, client, main.CATALOG_PATH, role)
    assert r.status_code == 200, r.text
    body = r.json()
    assert [i["publication"]["publication_id"] for i in body["items"]] == [p]
    assert body["items"][0]["import_state"] is None and body["next_cursor"] is None and body["degraded"] is False
    assert r.headers["cache-control"] == "no-store"
    fiche = get(app, client, entry_url(p), role)
    assert fiche.status_code == 200, fiche.text
    data = fiche.json()
    assert data["publication"]["status"] == "active" and data["publication"]["tx"]["tx_hash"] == TX
    assert data["producer"] == {"org_id": ORG_B, "display_name": "Organisation B", "available": True}
    # Métadonnées du registre uniquement : aucun contenu, aucune clé, aucune enveloppe.
    assert not {"content", "envelopes", "wrapped_key", "plaintext"} & set(data["publication"])


# ------------------------------------------------------------------ CA2 : C ne voit pas
def test_non_destinataire_ne_voit_ni_liste_ni_fiche(app, client):
    hidden = app.state.chain.add(2, author=ORG_B, recipients=(ORG_C,))  # A n'est pas destinataire
    own = app.state.chain.add(3, author=ORG_A, recipients=(ORG_A, ORG_B))  # publication de A : pas au catalogue
    body = get(app, client, main.CATALOG_PATH).json()
    assert body["items"] == []
    for p in (hidden, own, pub(77)):
        r = get(app, client, entry_url(p))
        assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"
        assert ORG_C not in r.text and "0x" + "e" * 64 not in r.text  # même réponse qu'une référence inconnue


def test_documentation_distingue_registre_et_catalogue():
    assert "lisible par tout nœud" in catalog.__doc__ and "pas une confidentialité" in catalog.__doc__


# ------------------------------------------------------------------ CA3 : filtres et pagination
def test_filtres_et_pagination_restent_dans_mes_droits(app, client):
    chain = app.state.chain
    mine = [chain.add(n, author=ORG_B if n % 2 else ORG_C, block=100 - n) for n in range(1, 8)]
    chain.add(20, author=ORG_B, recipients=(ORG_C,), block=200)  # pas pour A, en tête d'index
    withdrawn = chain.add(21, author=ORG_B, status="withdrawn", block=150)
    seen, cursor = [], None
    while True:
        params = {"limit": "3"} | ({"cursor": cursor} if cursor else {})
        body = get(app, client, main.CATALOG_PATH, **params).json()
        assert len(body["items"]) <= 3
        seen += [i["publication"]["publication_id"] for i in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert seen == [withdrawn] + mine and pub(20) not in seen
    by_b = get(app, client, main.CATALOG_PATH, producer=ORG_B).json()["items"]
    assert {i["publication"]["author_org_id"] for i in by_b} == {ORG_B}
    assert pub(20) not in [i["publication"]["publication_id"] for i in by_b]
    active = get(app, client, main.CATALOG_PATH, status="active").json()["items"]
    assert withdrawn not in [i["publication"]["publication_id"] for i in active]
    gone = get(app, client, main.CATALOG_PATH, status="withdrawn").json()["items"]
    assert [i["publication"]["publication_id"] for i in gone] == [withdrawn]
    # Un producteur dont A n'est destinataire de rien : liste vide, jamais les publications d'une autre organisation.
    assert get(app, client, main.CATALOG_PATH, producer=ORG_D).json()["items"] == []


@pytest.mark.parametrize("params", [{"producer": "B"}, {"status": "draft"}, {"limit": "0"}, {"limit": "51"},
                                    {"limit": "x"}, {"cursor": "-1"}, {"cursor": "a"}])
def test_parametres_invalides(app, client, params):
    r = get(app, client, main.CATALOG_PATH, **params)
    assert r.status_code == 422 and r.json()["code"] == "VALIDATION_FAILED"


def test_organisation_non_modifiable_par_parametre(app, client):
    app.state.chain.add(1, author=ORG_C, recipients=(ORG_B,))
    for name in ("org_id", "recipient", "org"):
        assert get(app, client, main.CATALOG_PATH, **{name: ORG_B}).json()["items"] == []


def test_lectures_de_preuves_bornees(app, client):
    chain = app.state.chain
    for n in range(1, 251):
        chain.add(n, author=ORG_B, recipients=(ORG_C,), block=n)
    body = get(app, client, main.CATALOG_PATH).json()
    assert body["items"] == [] and chain.proof_reads == catalog.MAX_READS and body["next_cursor"] == "200"


# ------------------------------------------------------------------ CA4 : perte de référence de droits
def test_destinataire_retire_disparait_sans_cache(app, client):
    p = app.state.chain.add(1, author=ORG_B)
    assert len(get(app, client, main.CATALOG_PATH).json()["items"]) == 1
    app.state.chain.proofs[(p, 1)]["recipients"] = [ORG_C]
    assert get(app, client, main.CATALOG_PATH).json()["items"] == []
    assert get(app, client, entry_url(p)).status_code == 404


def test_droits_illisibles_masquent_la_version(app, client):
    chain = app.state.chain
    ok = chain.add(1, author=ORG_B, block=5)
    lost = chain.add(2, author=ORG_B, block=6)
    assert len(get(app, client, main.CATALOG_PATH).json()["items"]) == 2
    chain.proofs_down.add(lost)
    body = get(app, client, main.CATALOG_PATH).json()
    assert [i["publication"]["publication_id"] for i in body["items"]] == [ok] and body["degraded"] is True
    r = get(app, client, entry_url(lost))
    assert r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE"


def test_registre_ou_index_indisponible(app, client):
    chain = app.state.chain
    chain.add(1, author=ORG_B)
    chain.proofs_down.add("all")
    r = get(app, client, main.CATALOG_PATH)
    assert r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE"
    chain.proofs_down.clear()
    chain.index_down = True
    assert get(app, client, main.CATALOG_PATH).json()["code"] == "CHAIN_UNREACHABLE"


def test_index_en_retard_signale(app, client):
    app.state.chain.add(1, author=ORG_B)
    app.state.chain.degraded = True
    body = get(app, client, main.CATALOG_PATH).json()
    assert body["degraded"] is True and len(body["items"]) == 1


def test_version_absente_du_registre_ignoree(app, client):
    p = app.state.chain.add(1, author=ORG_B)
    del app.state.chain.proofs[(p, 1)]  # index en avance ou réorganisation
    body = get(app, client, main.CATALOG_PATH).json()
    assert body["items"] == [] and body["degraded"] is False


def test_producteur_indisponible_dans_l_annuaire(app, client):
    p = app.state.chain.add(1, author=ORG_D)
    assert get(app, client, entry_url(p)).json()["producer"] == {"org_id": ORG_D, "display_name": None,
                                                                 "available": False}
    q = app.state.chain.add(2, author=ORG_B)
    app.state.directory.down = True
    assert get(app, client, entry_url(q)).json()["producer"]["available"] is False


@pytest.mark.parametrize("ref", [("x", "1"), (pub(1), "0"), (pub(1), "70000"), (pub(1), "abc")])
def test_reference_invalide(app, client, ref):
    assert get(app, client, entry_url(*ref)).status_code == 404


def test_sans_jeton_refuse(app, client):
    assert client.get(main.CATALOG_PATH).status_code == 401
    assert client.get(entry_url(pub(1))).status_code == 401


# ------------------------------------------------------------------ adaptateur index
def test_lecteur_index_du_registre():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"items": [], "index": {"degraded": False, "checkpoint": 3}})

    issuer = CallerTokenIssuer(ed25519.Ed25519PrivateKey.generate(), org_slug="org-a", caller="sharing")
    reader = exchange.ChainReader("http://blockchain-org-a:8003", issuer, transport=httpx.MockTransport(handler))
    assert reader.candidates(ORG_A)["index"]["checkpoint"] == 3
    assert seen[0].url.path == "/internal/chain/index/publications" and seen[0].url.params["recipient"] == ORG_A
    with pytest.raises(ProblemError):
        exchange.UnconfiguredChain().candidates(ORG_A)
