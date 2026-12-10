"""Tests US-019 : création locale, validation avant tout appel MISP, rôles, isolation et idempotence."""
from __future__ import annotations

import copy
import uuid
from datetime import date

import pytest
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway

from app import creation, main, misp
from tests.test_events import API_KEY, MISP_A, ORG_A, ORG_B, FakeMISP

VALID = {
    "info": "[SYNTHÉTIQUE ZTC] Hameçonnage ciblant la paie",
    "date": "2026-12-01",
    "description": "Courriels imitant le service RH.",
    "source": "Signalement interne n°42",
    "attributes": [
        {"type": "domain", "value": "paie-rh.example"},
        {"type": "ip-dst", "value": "198.51.100.23"},
        {"type": "sha256", "value": "A" * 64, "comment": "pièce jointe"},
        {"type": "url", "value": "https://paie-rh.example/login"},
    ],
}


class CreatingMISP(FakeMISP):
    """MISP factice qui accepte add_event et refuse un UUID déjà présent, comme MISP."""

    created: list[dict] = []
    add_outcome = "ok"

    def add_event(self, event, pythonify=False):
        if type(self).add_outcome == "errors":
            return {"errors": (500, "internal error")}
        corpus = self.corpora[self.url]
        if any(raw["Event"]["uuid"] == event["uuid"] for raw in corpus):
            return {"errors": (403, "Event already exists")}
        stored = copy.deepcopy(event)
        stored.update({"Orgc": {"name": "ORGNAME-A"}, "Org": {"name": "ORGNAME-A"}, "Tag": [],
                       "attribute_count": str(len(event["Attribute"]))})
        for index, attribute in enumerate(stored["Attribute"]):
            attribute["uuid"] = str(uuid.uuid4())
        corpus.append({"Event": stored})
        type(self).created.append(copy.deepcopy(event))
        return {"Event": copy.deepcopy(stored)}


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
    monkeypatch.setattr(misp, "PyMISP", CreatingMISP)
    corpora = {url: copy.deepcopy(events) for url, events in FakeMISP.corpora.items()}
    monkeypatch.setattr(CreatingMISP, "corpora", corpora)
    CreatingMISP.outcome = "ok"
    CreatingMISP.add_outcome = "ok"
    CreatingMISP.calls = []
    CreatingMISP.created = []
    with TestClient(main.create_app()) as test_client:
        test_client.app.state.misp_config_store.save(MISP_A, "misp_api_key")
        yield test_client


def post(client, gateway, body, *, key=None, role="contributor"):
    headers = gateway.headers(role, "cti")
    headers["Idempotency-Key"] = key or str(uuid.uuid4())
    return client.post(main.EVENTS_PATH, json=body, headers=headers)


def test_creation_locale_puis_relecture(client, gateway):
    response = post(client, gateway, VALID)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["replayed"] is False and body["distribution"] == "0"
    assert response.headers["location"] == f"{main.EVENTS_PATH}/{body['uuid']}"
    sent = CreatingMISP.created[0]
    assert sent["distribution"] == "0" and sent["published"] is False
    assert {a["distribution"] for a in sent["Attribute"]} == {"5"}
    assert {"type": "sha256", "value": "a" * 64} == {k: sent["Attribute"][2][k] for k in ("type", "value")}
    # Relue par le service CTI (US-018) : IOC, description et source présents, partage impossible.
    detail = client.get(response.headers["location"], headers=gateway.headers("reader", "cti"))
    assert detail.status_code == 200, detail.text
    values = {a["value"] for a in detail.json()["attributes"]}
    assert {"paie-rh.example", "198.51.100.23", "Courriels imitant le service RH.", "Signalement interne n°42"} <= values
    assert detail.json()["restrictions"]["shareable"] is False


def test_administrateur_peut_creer(client, gateway):
    assert post(client, gateway, VALID, role="org_admin").status_code == 201


@pytest.mark.parametrize("role", ["reader", "coordinator"])
def test_roles_refuses_sans_appel_misp(client, gateway, role):
    response = post(client, gateway, VALID, role=role)
    assert response.status_code == 403
    assert CreatingMISP.created == [] and CreatingMISP.calls == []


def test_autre_organisation_refusee(client, tmp_path):
    other = FakeGateway(tmp_path / "gateway-b", "org-b", ORG_B)
    response = post(client, other, VALID)
    assert response.status_code in (401, 403)
    assert CreatingMISP.created == []


def test_resoumission_meme_cle_sans_doublon(client, gateway):
    key = str(uuid.uuid4())
    first = post(client, gateway, VALID, key=key)
    second = post(client, gateway, VALID, key=key)
    assert first.status_code == 201 and second.status_code == 200
    assert second.json()["uuid"] == first.json()["uuid"] and second.json()["replayed"] is True
    assert len(CreatingMISP.created) == 1


def test_meme_cle_autre_contenu_refusee(client, gateway):
    key = str(uuid.uuid4())
    assert post(client, gateway, VALID, key=key).status_code == 201
    other = dict(VALID, info="Autre titre")
    response = post(client, gateway, other, key=key)
    assert response.status_code == 409 and response.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert len(CreatingMISP.created) == 1


def test_reprise_apres_echec_misp(client, gateway):
    key = str(uuid.uuid4())
    CreatingMISP.add_outcome = "errors"
    assert post(client, gateway, VALID, key=key).status_code in (502, 503)
    CreatingMISP.add_outcome = "ok"
    response = post(client, gateway, VALID, key=key)
    assert response.status_code == 201 and len(CreatingMISP.created) == 1


def test_deux_cles_deux_evenements(client, gateway):
    a, b = post(client, gateway, VALID), post(client, gateway, VALID)
    assert a.json()["uuid"] != b.json()["uuid"] and len(CreatingMISP.created) == 2


@pytest.mark.parametrize("key", [None, "pas-un-uuid", "00000000-0000-1000-8000-000000000000"])
def test_cle_idempotence_obligatoire(client, gateway, key):
    headers = gateway.headers("contributor", "cti")
    if key:
        headers["Idempotency-Key"] = key
    response = client.post(main.EVENTS_PATH, json=VALID, headers=headers)
    assert response.status_code == 422 and CreatingMISP.created == []


@pytest.mark.parametrize("change, field", [
    ({"info": "  "}, "/info"),
    ({"date": None}, "/date"),
    ({"date": "01/12/2026"}, "/date"),
    ({"date": "2999-01-01"}, "/date"),
    ({"attributes": []}, "/attributes"),
    ({"threat_level_id": "9"}, "/threat_level_id"),
    ({"org_id": ORG_B}, "/org_id"),
    ({"distribution": "3"}, "/distribution"),
])
def test_champs_invalides_rien_n_est_cree(client, gateway, change, field):
    body = {**VALID, **change}
    response = post(client, gateway, body)
    assert response.status_code == 422, response.text
    assert field in {e["pointer"] for e in response.json()["errors"]}
    assert CreatingMISP.created == [] and CreatingMISP.calls == []


@pytest.mark.parametrize("kind, value", [
    ("domain", "pas un domaine"), ("domain", "-bad.example"), ("domain", "localhost"),
    ("ip-dst", "999.1.1.1"), ("ip-src", "10.0.0"),
    ("sha256", "a" * 63), ("md5", "z" * 32), ("sha1", "a" * 41),
    ("url", "javascript:alert(1)"), ("url", "http://"), ("email-src", "bob@"),
    ("AS", "ASXYZ"), ("filename", "../../etc/passwd"), ("mutex", "x"),
])
def test_ioc_invalide_signale_avant_creation(client, gateway, kind, value):
    body = {**VALID, "attributes": VALID["attributes"] + [{"type": kind, "value": value}]}
    response = post(client, gateway, body)
    assert response.status_code == 422, response.text
    assert any(e["pointer"].startswith("/attributes/4/") for e in response.json()["errors"])
    assert CreatingMISP.created == []


def test_toutes_les_erreurs_renvoyees_ensemble(client, gateway):
    body = {"info": "", "attributes": [{"type": "domain", "value": "x"}, {"type": "ip-dst", "value": "1.2.3"}]}
    fields = {e["pointer"] for e in post(client, gateway, body).json()["errors"]}
    assert {"/info", "/date", "/attributes/0/value", "/attributes/1/value"} <= fields


def test_ioc_en_double_refuse(client, gateway):
    body = {**VALID, "attributes": [{"type": "sha256", "value": "a" * 64}, {"type": "sha256", "value": "A" * 64}]}
    assert post(client, gateway, body).status_code == 422


def test_misp_indisponible(client, gateway):
    CreatingMISP.outcome = "unavailable"
    response = post(client, gateway, VALID)
    assert response.status_code == 503 and CreatingMISP.created == []


def test_reponse_sans_secret(client, gateway):
    response = post(client, gateway, VALID)
    assert API_KEY not in response.text


@pytest.mark.parametrize("kind, value", [
    ("domain", "exemple.fr"), ("domain", "xn--bcher-kva.example"), ("domain", "bücher.example"),
    ("hostname", "mail.paie-rh.example"), ("ip-dst", "2001:db8::1"), ("ip-src", "203.0.113.7"),
    ("url", "https://198.51.100.4:8443/a?b=c"), ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
    ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"), ("sha512", "f" * 128),
    ("email-src", "rh@paie-rh.example"), ("AS", "AS64500"), ("filename", "facture.pdf.exe"),
    ("user-agent", "Mozilla/5.0"), ("text", "note libre"),
])
def test_formats_valides(kind, value):
    assert creation.ioc_error(kind, value) is None


def test_uuid_deterministe_par_organisation():
    key = str(uuid.uuid4())
    assert creation.event_uuid_for(ORG_A, key) == creation.event_uuid_for(ORG_A, key)
    assert creation.event_uuid_for(ORG_A, key) != creation.event_uuid_for(ORG_B, key)


def test_date_du_jour_acceptee():
    parsed = creation.parse_new_event({**VALID, "date": "2026-12-09"}, today=date(2026, 12, 9))
    assert parsed.date == "2026-12-09"
