"""Tests US-021 côté CTI : vue partageable filtrée, règles de diffusion ADR-001 et appelant sharing uniquement."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource
from ztc_auth.testing import FakeCaller, FakeGateway

from app import main
from tests.test_creation import CreatingMISP, client, gateway  # noqa: F401 (fixtures)
from tests.test_enrichment import BODY, EnrichingMISP, enrich, enriching  # noqa: F401
from tests.test_events import KNOWN_UUID, ORG_A, ORG_B

# Image : ZTC_CONTRACT_SCHEMAS_DIR=/opt/ztc/schemas ; dépôt : Docs/contracts/v1/schemas.
SCHEMAS = Path(os.environ.get("ZTC_CONTRACT_SCHEMAS_DIR") or
               Path(__file__).resolve().parents[3] / "Docs" / "contracts" / "v1" / "schemas")
SHARED_UUID = "3d6f0c1e-5b2a-4c3d-9e8f-1a2b3c4d5e6f"
ATTR = {k: f"3d6f0c1e-5b2a-4c3d-9e8f-00000000000{k}" for k in range(1, 9)}


def _shared_event(**changes):
    attributes = [
        {"uuid": ATTR[1], "type": "domain", "category": "Network activity", "value": "paie-rh.example",
         "to_ids": True, "distribution": "5", "comment": "vu par l'équipe SOC le 12 (interne)",
         "first_seen": "2026-12-01T08:00:00.000000+00:00"},
        {"uuid": ATTR[2], "type": "ip-dst", "category": "Network activity", "value": "198.51.100.23",
         "to_ids": True, "distribution": "5"},
        {"uuid": ATTR[3], "type": "sha256", "category": "Payload delivery", "value": "a" * 64,
         "to_ids": True, "distribution": "0"},
        {"uuid": ATTR[4], "type": "comment", "category": "Other", "value": "note privée de l'analyste",
         "to_ids": False, "distribution": "5", "comment": "ztc:observation"},
        {"uuid": ATTR[5], "type": "sha512", "category": "Payload delivery", "value": "b" * 128,
         "to_ids": True, "distribution": "5"},
        {"uuid": ATTR[6], "type": "text", "category": "External analysis",
         "value": "T1566.002 Spearphishing Link : lien vers le faux portail", "to_ids": False, "distribution": "5",
         "comment": "ztc:attack=T1566.002;mitre-attack-enterprise@15.1r1"},
        {"uuid": ATTR[7], "type": "url", "category": "Network activity", "value": "https://paie-rh.example/x",
         "to_ids": True, "distribution": "4"},
    ]
    event = {
        "uuid": SHARED_UUID, "info": "[SYNTHÉTIQUE ZTC] Hameçonnage paie (partageable)", "date": "2026-12-01",
        "threat_level_id": "2", "analysis": "1", "distribution": "1", "published": False,
        "Orgc": {"name": "ORGNAME-A"}, "Org": {"name": "ORGNAME-A"},
        "Tag": [{"name": "tlp:green"}, {"name": "workflow:state=\"incomplete\""},
                {"name": "misp-galaxy:mitre-attack-pattern=\"Spearphishing Link - T1566.002\""},
                {"name": "interne:dossier=RH-42"}],
        "Attribute": attributes, "attribute_count": str(len(attributes)),
    }
    event.update(changes)
    return {"Event": event}


@pytest.fixture
def sharing(enriching, caller_dir):  # noqa: F811
    corpus = EnrichingMISP.corpora[next(iter(EnrichingMISP.corpora))]
    corpus.append(_shared_event())
    return FakeCaller(caller_dir, "org-a", "sharing")


@pytest.fixture(autouse=True)
def caller_dir(monkeypatch, tmp_path):
    keys = tmp_path / "callers"
    keys.mkdir()
    monkeypatch.setenv("CALLER_PUBLIC_KEY_DIR", str(keys))
    yield keys


def call(client, caller, body, headers=None):  # noqa: F811
    return client.post(main.FILTERED_EVENTS_PATH, json=body, headers=headers or caller.headers("cti"))


def select(*keys, event=SHARED_UUID, **extra):
    return {"source_event_uuid": event, "selected_attribute_uuids": [ATTR[k] for k in keys], **extra}


def validate(document):
    registry = Registry().with_resources(
        (f"https://contracts.zerotrustchain.local/v1/schemas/{p.name}", Resource.from_contents(json.loads(p.read_text("utf-8"))))
        for p in SCHEMAS.glob("*.schema.json"))
    schema = json.loads((SCHEMAS / "filtered-event.schema.json").read_text("utf-8"))
    jsonschema.Draft202012Validator(schema, registry=registry, format_checker=jsonschema.FormatChecker()).validate(document)


def test_vue_filtree_conforme_et_limitee_a_la_selection(enriching, sharing):
    response = call(enriching, sharing, select(1, 2))
    assert response.status_code == 200, response.text
    body = response.json()
    validate(body)
    assert [a["uuid"] for a in body["Event"]["Attribute"]] == [ATTR[1], ATTR[2]]
    first = body["Event"]["Attribute"][0]
    assert "comment" not in first and first["first_seen"] == "2026-12-01T08:00:00Z"
    assert body["restrictions"] == {"tlp": "green", "misp_distribution": "1"}
    tags = {t["name"] for t in body["Event"]["Tag"]}
    assert "tlp:green" in tags and not any(t.startswith(("workflow:", "interne:")) for t in tags)
    assert body["attack_techniques"] == ["T1566.002"]
    text = json.dumps(body, ensure_ascii=False)
    for secret in ("note privée", "interne", "RH-42", "Orgc", "ORGNAME-A", "a" * 64):
        assert secret not in text


def test_etiquettes_et_attack_facultatifs(enriching, sharing):
    body = call(enriching, sharing, select(2, include_tags=False, include_attack=False)).json()
    assert "Tag" not in body["Event"] and "attack_techniques" not in body
    validate(body)


@pytest.mark.parametrize("key, message", [
    (3, "diffusion restreinte"), (4, "interne"), (5, "hors du format"), (7, "diffusion restreinte"),
])
def test_attributs_non_partageables(enriching, sharing, key, message):
    response = call(enriching, sharing, select(1, key))
    assert response.status_code == 422
    errors = response.json()["errors"]
    assert errors[0]["pointer"] == "/selected_attribute_uuids/1" and message in errors[0]["message"]


def test_attribut_d_un_autre_evenement(enriching, sharing):
    response = call(enriching, sharing, select(1, 8))  # 8 : n'appartient pas à l'événement
    assert response.status_code == 422 and response.json()["code"] == "VALIDATION_FAILED"


@pytest.mark.parametrize("changes, fragment", [
    ({"distribution": "0"}, "Organisation seulement"),
    ({"distribution": "4"}, "groupe de partage"),
    ({"Tag": [{"name": "tlp:red"}]}, "TLP:RED"),
    ({"Tag": []}, "sans TLP"),
    ({"Orgc": {"name": "ORGNAME-B"}}, "reçu d'une autre organisation"),
    ({"Orgc": {"name": "ORGNAME-B"}, "distribution": "3", "Tag": [{"name": "tlp:amber"}]}, "reçu"),
    ({"Orgc": {"name": "ORGNAME-B"}, "distribution": "3", "Tag": [{"name": "tlp:amber+strict"}]}, "reçu"),
])
def test_diffusion_d_origine_jamais_elargie(enriching, sharing, changes, fragment):
    corpus = EnrichingMISP.corpora[next(iter(EnrichingMISP.corpora))]
    corpus[-1] = _shared_event(**changes)
    response = call(enriching, sharing, select(1))
    assert response.status_code == 422, response.text
    assert response.json()["code"] == "DISTRIBUTION_VIOLATION" and fragment in response.json()["detail"]


def test_evenement_recu_republiable_s_il_circule_deja(enriching, sharing):
    corpus = EnrichingMISP.corpora[next(iter(EnrichingMISP.corpora))]
    corpus[-1] = _shared_event(Orgc={"name": "ORGNAME-B"}, distribution="3")
    assert call(enriching, sharing, select(1)).status_code == 200


def test_evenement_inconnu(enriching, sharing):
    body = select(1, event="00000000-0000-4000-8000-000000000000")
    assert call(enriching, sharing, body).status_code == 404


@pytest.mark.parametrize("body", [
    {"source_event_uuid": SHARED_UUID, "selected_attribute_uuids": []},
    {"source_event_uuid": "x", "selected_attribute_uuids": [ATTR[1]]},
    {"source_event_uuid": SHARED_UUID, "selected_attribute_uuids": [ATTR[1], ATTR[1]]},
    {"source_event_uuid": SHARED_UUID, "selected_attribute_uuids": [ATTR[1]], "org_id": ORG_B},
])
def test_requete_invalide(enriching, sharing, body):
    assert call(enriching, sharing, body).status_code == 422


@pytest.mark.parametrize("role", ["reader", "contributor", "org_admin"])
def test_utilisateurs_refuses_meme_via_passerelle(enriching, gateway, sharing, role):  # noqa: F811
    response = call(enriching, sharing, select(1), headers=gateway.headers(role, "cti"))
    assert response.status_code in (401, 403)


def test_autre_appelant_ou_autre_organisation_refuses(enriching, sharing, caller_dir, tmp_path):
    other = FakeCaller(caller_dir, "org-a", "admin")
    assert call(enriching, other, select(1)).status_code in (401, 403)
    foreign = FakeCaller(tmp_path / "b-keys", "org-b", "sharing")
    assert call(enriching, foreign, select(1)).status_code in (401, 403)
    assert ORG_A != ORG_B
