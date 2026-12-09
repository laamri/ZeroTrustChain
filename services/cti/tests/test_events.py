"""Tests US-018 : liste paginée, filtres, détail, isolation entre organisations et erreurs MISP."""
from __future__ import annotations

import base64
import copy
import json

import pytest
import requests
from fastapi.testclient import TestClient
from pymisp.exceptions import PyMISPError
from ztc_auth.testing import FakeGateway

from app import events, main, misp

ORG_A = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"
API_KEY = "cle-api-test-ne-pas-utiliser-en-production"
MISP_A = "https://misp-a.example.test"
MISP_B = "https://misp-b.example.test"

# Événement connu du corpus synthétique (tests/fixtures/cti/valid/evt-001.json, US-004).
KNOWN_UUID = "558c4f1b-9203-5dcf-bc6f-d6a0d1e86275"
B_ONLY_UUID = "0b8a2f6e-6a51-4f1c-9a52-1f0f3b1f9b10"


def _event(uuid, info, day, *, tlp="green", distribution="1", types=("domain",), extra=None):
    attributes = [
        {"uuid": f"{uuid[:-4]}{index:04d}", "type": kind, "category": "Network activity",
         "value": f"{kind}-{index}.example", "to_ids": True, "distribution": 5, "comment": ""}
        for index, kind in enumerate(types)
    ]
    event = {
        "uuid": uuid, "info": info, "date": day, "threat_level_id": "2", "analysis": "2",
        "distribution": distribution, "published": False,
        "Orgc": {"name": "ORGNAME-A"}, "Org": {"name": "ORGNAME-A"},
        "Tag": [{"name": 'zerotrustchain:synthetic="true"'}] + ([{"name": f"tlp:{tlp}"}] if tlp else []),
        "Attribute": attributes, "attribute_count": str(len(attributes)),
    }
    event.update(extra or {})
    return {"Event": event}


CORPUS_A = [
    _event(KNOWN_UUID, "[SYNTHÉTIQUE ZTC] Campagne de phishing : faux portail de connexion", "2026-11-03",
           distribution="0", types=("domain", "url", "ip-dst"),
           extra={"Object": [{"name": "file", "Attribute": [
               {"uuid": "11111111-2222-4333-8444-555555555555", "type": "sha256", "category": "Payload delivery",
                "value": "a" * 64, "to_ids": True, "distribution": "5"}]}]}),
    _event("1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a01", "[SYNTHÉTIQUE ZTC] Rançongiciel : note de rançon", "2026-11-05",
           types=("sha256", "filename")),
    _event("1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a02", "[SYNTHÉTIQUE ZTC] Scan SSH", "2026-11-07", tlp="red",
           types=("ip-src",)),
    _event("1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a03", "[SYNTHÉTIQUE ZTC] Phishing bancaire", "2026-11-10",
           tlp="amber", types=("url", "email-src")),
    _event("1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a04", "[SYNTHÉTIQUE ZTC] Botnet IoT", "2026-11-12", tlp=None,
           types=("ip-dst", "user-agent")),
]
CORPUS_B = [_event(B_ONLY_UUID, "[SYNTHÉTIQUE ZTC] Événement privé de B", "2026-11-04", types=("domain",))]


class FakeMISP:
    """Deux instances MISP distinctes, indexées par URL ; enregistre chaque recherche reçue."""

    corpora = {MISP_A + "/": CORPUS_A, MISP_B + "/": CORPUS_B}
    outcome = "ok"
    calls: list[dict] = []

    def __init__(self, url, key, **kwargs):
        self.url = url
        if type(self).outcome == "unavailable":
            try:
                raise requests.exceptions.ConnectionError("connection refused")
            except requests.exceptions.ConnectionError as exc:
                raise PyMISPError("Unable to connect to MISP") from exc
        if type(self).outcome == "auth":
            raise PyMISPError("Unable to get user settings: (403, authentication failed)")

    def search(self, controller="events", return_format="json", pythonify=False, **params):
        type(self).calls.append({"url": self.url, **params})
        if type(self).outcome == "errors":
            return {"errors": (500, "internal error")}
        if type(self).outcome == "garbage":
            return [{"not": "an event"}]
        found = []
        for raw in self.corpora[self.url]:
            event = raw["Event"]
            if params.get("uuid") and event["uuid"] != params["uuid"]:
                continue
            if params.get("eventinfo") and params["eventinfo"].strip("%").lower() not in event["info"].lower():
                continue
            if params.get("date_from") and event["date"] < params["date_from"]:
                continue
            if params.get("date_to") and event["date"] > params["date_to"]:
                continue
            if params.get("type_attribute") and params["type_attribute"] not in {
                    a["type"] for a in event["Attribute"]}:
                continue
            item = copy.deepcopy(raw)
            if params.get("metadata"):
                item["Event"].pop("Attribute", None)
                item["Event"].pop("Object", None)
            found.append(item)
        page, limit = params.get("page", 1), params.get("limit")
        if limit:
            found = found[(page - 1) * limit: page * limit]
        return found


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
    monkeypatch.setattr(misp, "PyMISP", FakeMISP)
    FakeMISP.outcome = "ok"
    FakeMISP.calls = []
    with TestClient(main.create_app()) as test_client:
        test_client.app.state.misp_config_store.save(MISP_A, "misp_api_key")
        yield test_client


def get(client, gateway, path, role="contributor", **params):
    return client.get(path, params=params, headers=gateway.headers(role, "cti"))


def all_pages(client, gateway, **params):
    items, cursor, pages = [], None, 0
    while True:
        query = dict(params, **({"cursor": cursor} if cursor else {}))
        response = get(client, gateway, main.EVENTS_PATH, **query)
        assert response.status_code == 200, response.text
        body = response.json()
        items += body["items"]
        pages += 1
        cursor = body["next_cursor"]
        if cursor is None:
            return items, pages


# ------------------------------------------------------------------ critère 1 : retrouver et ouvrir

def test_liste_retrouve_un_evenement_connu_sans_attributs(client, gateway):
    response = get(client, gateway, main.EVENTS_PATH, limit=10)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["next_cursor"] is None
    known = next(item for item in body["items"] if item["uuid"] == KNOWN_UUID)
    assert known == {
        "uuid": KNOWN_UUID,
        "info": "[SYNTHÉTIQUE ZTC] Campagne de phishing : faux portail de connexion",
        "date": "2026-11-03",
        "tlp": "green",
        "distribution": "0",
        "shareable": False,
        "published": False,
        "source": "ORGNAME-A",
        "attribute_count": 3,
    }
    # La liste ne demande que les métadonnées : le corpus n'est jamais chargé en entier.
    assert FakeMISP.calls[-1]["metadata"] is True
    assert "Attribute" not in response.text


def test_detail_affiche_contexte_attributs_source_et_restrictions(client, gateway):
    response = get(client, gateway, f"{main.EVENTS_PATH}/{KNOWN_UUID}", role="reader")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["info"].startswith("[SYNTHÉTIQUE ZTC] Campagne de phishing")
    assert body["source"] == {"creator_org": "ORGNAME-A", "owner_org": "ORGNAME-A"}
    assert body["restrictions"] == {"tlp": "green", "distribution": "0", "sharing_group": None, "shareable": False}
    assert body["attribute_count"] == 4
    assert body["attributes_truncated"] is False
    assert [a["type"] for a in body["attributes"]] == ["domain", "url", "ip-dst", "sha256"]
    assert body["attributes"][-1]["object"] == "file"
    assert body["attributes"][0]["distribution"] == "5"
    assert 'zerotrustchain:synthetic="true"' in body["tags"]
    assert API_KEY not in response.text


@pytest.mark.parametrize(("index", "tlp", "shareable"), [(1, "green", True), (2, "red", False),
                                                         (3, "amber", True), (4, None, False)])
def test_restrictions_tlp_et_partage(client, gateway, index, tlp, shareable):
    uuid = CORPUS_A[index]["Event"]["uuid"]
    body = get(client, gateway, f"{main.EVENTS_PATH}/{uuid}").json()
    assert body["restrictions"]["tlp"] == tlp
    assert body["restrictions"]["shareable"] is shareable


# ------------------------------------------------------------------ critère 2 : pagination et filtres

def test_pagination_complete_stable_et_sans_doublon(client, gateway):
    first, pages = all_pages(client, gateway, limit=2)
    second, _ = all_pages(client, gateway, limit=2)
    assert pages == 3
    assert [i["uuid"] for i in first] == [i["uuid"] for i in second]
    assert sorted(i["uuid"] for i in first) == sorted(e["Event"]["uuid"] for e in CORPUS_A)
    assert [call["page"] for call in FakeMISP.calls[:3]] == [1, 2, 3]


def test_page_pleine_en_fin_de_liste_donne_une_page_vide_finale(client, gateway):
    items, pages = all_pages(client, gateway, limit=5)
    assert len(items) == 5 and pages == 2


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"q": KNOWN_UUID}, [KNOWN_UUID]),
        ({"q": KNOWN_UUID.upper()}, [KNOWN_UUID]),
        ({"q": "phishing"}, [KNOWN_UUID, "1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a03"]),
        ({"date_from": "2026-11-06", "date_to": "2026-11-10"},
         ["1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a02", "1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a03"]),
        ({"ioc_type": "sha256"}, ["1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a01"]),
        ({"q": "phishing", "ioc_type": "email-src"}, ["1a6a0e4c-0e3c-4f4e-9c55-6f1e3c1b2a03"]),
    ],
)
def test_filtres(client, gateway, params, expected):
    response = get(client, gateway, main.EVENTS_PATH, **params)
    assert response.status_code == 200, response.text
    assert [item["uuid"] for item in response.json()["items"]] == expected


def test_filtres_transmis_a_misp(client, gateway):
    get(client, gateway, main.EVENTS_PATH, q="ssh", date_from="2026-11-01", ioc_type="ip-src", limit=7)
    call = FakeMISP.calls[-1]
    assert call["eventinfo"] == "%ssh%"
    assert call["date_from"] == "2026-11-01"
    assert call["type_attribute"] == "ip-src"
    assert (call["page"], call["limit"]) == (1, 7)


def test_pagination_conserve_les_filtres(client, gateway):
    items, pages = all_pages(client, gateway, q="ZTC", date_from="2026-11-05", limit=1)
    assert len(items) == 4
    assert all(call["eventinfo"] == "%ZTC%" and call["date_from"] == "2026-11-05" for call in FakeMISP.calls)


@pytest.mark.parametrize(
    "params",
    [
        {"date_from": "03/11/2026"},
        {"date_from": "2026-11-10", "date_to": "2026-11-01"},
        {"ioc_type": "bitcoin"},
        {"limit": 0},
        {"limit": 101},
        {"limit": "abc"},
        {"q": "x" * 129},
        {"cursor": "pas-un-curseur"},
        {"cursor": base64.urlsafe_b64encode(json.dumps({"v": 1, "p": 1, "l": 25}).encode()).decode()},
    ],
)
def test_filtres_ou_curseur_invalides(client, gateway, params):
    response = get(client, gateway, main.EVENTS_PATH, **params)
    assert response.status_code == 422
    assert response.json()["code"] == "VALIDATION_FAILED"
    assert FakeMISP.calls == []


def test_curseur_refuse_avec_d_autres_filtres_ou_taille(client, gateway):
    cursor = get(client, gateway, main.EVENTS_PATH, limit=2).json()["next_cursor"]
    assert cursor
    other_filter = get(client, gateway, main.EVENTS_PATH, limit=2, cursor=cursor, q="phishing")
    other_size = get(client, gateway, main.EVENTS_PATH, limit=3, cursor=cursor)
    assert [other_filter.status_code, other_size.status_code] == [422, 422]


def test_secret_api_jamais_expose(client, gateway):
    responses = [
        get(client, gateway, main.EVENTS_PATH),
        get(client, gateway, f"{main.EVENTS_PATH}/{KNOWN_UUID}"),
    ]
    for response in responses:
        assert API_KEY not in response.text
        assert "misp_api_key" not in response.text
        assert MISP_A not in response.text


# ------------------------------------------------------------------ critère 3 : isolation entre organisations

def test_evenement_de_b_introuvable_depuis_a(client, gateway):
    response = get(client, gateway, f"{main.EVENTS_PATH}/{B_ONLY_UUID}")
    assert response.status_code == 404
    assert response.json()["code"] == "NOT_FOUND"
    assert {call["url"] for call in FakeMISP.calls} == {MISP_A + "/"}


def test_org_id_ou_url_en_parametre_ignores(client, gateway):
    response = client.get(
        main.EVENTS_PATH,
        params={"org_id": ORG_B, "org_slug": "org-b", "url": MISP_B},
        headers=gateway.headers("contributor", "cti"),
    )
    assert response.status_code == 200
    assert B_ONLY_UUID not in response.text
    assert {call["url"] for call in FakeMISP.calls} == {MISP_A + "/"}


def test_jeton_de_b_refuse(client, tmp_path):
    other = FakeGateway(tmp_path / "gateway-b", "org-b", ORG_B)
    listing = client.get(main.EVENTS_PATH, headers=other.headers("contributor", "cti"))
    opening = client.get(f"{main.EVENTS_PATH}/{B_ONLY_UUID}", headers=other.headers("contributor", "cti"))
    assert [listing.status_code, opening.status_code] == [401, 401]
    assert FakeMISP.calls == []


def test_sans_jeton_refuse(client):
    assert client.get(main.EVENTS_PATH).status_code == 401
    assert FakeMISP.calls == []


@pytest.mark.parametrize("role", ["reader", "contributor", "org_admin"])
def test_roles_autorises(client, gateway, role):
    assert get(client, gateway, main.EVENTS_PATH, role=role).status_code == 200


def test_coordinateur_refuse(client, gateway):
    response = get(client, gateway, main.EVENTS_PATH, role="coordinator")
    assert response.status_code == 403
    assert FakeMISP.calls == []


@pytest.mark.parametrize("value", ["not-a-uuid", "..%2Fadmin", "558c4f1b9203"])
def test_identifiant_invalide(client, gateway, value):
    response = get(client, gateway, f"{main.EVENTS_PATH}/{value}")
    assert response.status_code in (404, 422)
    assert FakeMISP.calls == []


# ------------------------------------------------------------------ critère 4 : liste vide et MISP indisponible

def test_liste_vide(client, gateway):
    response = get(client, gateway, main.EVENTS_PATH, q="aucun-evenement-ne-correspond")
    assert response.status_code == 200
    assert response.json() == {"items": [], "next_cursor": None}


@pytest.mark.parametrize(
    ("outcome", "code", "status"),
    [
        ("unavailable", "MISP_UNREACHABLE", 503),
        ("auth", "MISP_AUTHENTICATION_FAILED", 502),
        ("errors", "MISP_INVALID_RESPONSE", 502),
        ("garbage", "MISP_INVALID_RESPONSE", 502),
    ],
)
@pytest.mark.parametrize("path", [main.EVENTS_PATH, f"{main.EVENTS_PATH}/{KNOWN_UUID}"])
def test_erreurs_misp_sans_faux_succes(client, gateway, outcome, code, status, path):
    FakeMISP.outcome = outcome
    response = get(client, gateway, path)
    if outcome == "garbage" and path != main.EVENTS_PATH:
        # Un résultat sans événement correspondant n'est pas l'événement demandé.
        assert response.status_code == 404
        return
    assert response.status_code == status
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == code
    assert API_KEY not in response.text


def test_misp_non_configure(client, gateway):
    client.app.state.misp_config_store.path.unlink()
    response = get(client, gateway, main.EVENTS_PATH)
    assert response.status_code == 409
    assert response.json()["code"] == "CONFLICT"


def test_secret_absent(client, gateway):
    (client.app.state.settings.misp_secrets_dir / "misp_api_key").unlink()
    response = get(client, gateway, main.EVENTS_PATH)
    assert response.status_code == 422
    assert FakeMISP.calls == []


# ------------------------------------------------------------------ projections unitaires

@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        (["tlp:white"], "clear"),
        (["TLP:AMBER+STRICT"], "amber+strict"),
        (["tlp:green", "tlp:red"], "red"),
        (["tlp:unknown"], None),
        ([], None),
    ],
)
def test_tlp_le_plus_restrictif(tags, expected):
    assert events.tlp_of(tags) == expected


def test_detail_tronque_au_dela_de_la_limite(monkeypatch):
    monkeypatch.setattr(events, "MAX_DETAIL_ATTRIBUTES", 2)
    body = events.detail(_event(KNOWN_UUID, "x", "2026-11-03", types=("domain", "url", "md5")))
    assert body["attribute_count"] == 3
    assert body["attributes_truncated"] is True
    assert len(body["attributes"]) == 2
