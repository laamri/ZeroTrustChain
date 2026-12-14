"""Tests US-032 (côté CTI) : écriture idempotente dans MISP d'un contenu reçu et vérifié."""
from __future__ import annotations

import copy

import pytest
from ztc_auth.testing import FakeCaller

from app import imports, main
from tests.test_creation import CreatingMISP, client, gateway  # noqa: F401 (fixtures)
from tests.test_events import ORG_A, ORG_B

PUB = "0x" + "42" * 32
DIGEST = "0x" + "d" * 64
CONTENT = {
    "profile": "cti-share/filtered-event/v1",
    "source_event_uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11",
    "restrictions": {"tlp": "amber", "misp_distribution": "4"},
    "attack_techniques": ["T1566.002"],
    "Event": {
        "uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11", "info": "Campagne de phishing synthétique (fixture)",
        "date": "2026-11-20", "threat_level_id": "2", "analysis": "1", "Tag": [{"name": "tlp:amber"}],
        "Attribute": [
            {"uuid": "8b0e7a64-1c2d-4e5f-9a8b-7c6d5e4f3a21", "type": "domain", "category": "Network activity",
             "value": "login-portal.example.com", "to_ids": True},
            {"uuid": "c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e6f", "type": "ip-dst", "category": "Network activity",
             "value": "203.0.113.42", "to_ids": True, "comment": "TEST-NET-3"},
        ],
    },
}


def body(version=1, previous=None, **extra):
    return {"plaintext": {"schema": "cti-share/plaintext/v1", "publication_id": PUB, "version": version,
                          "producer_org_id": ORG_B, "content": copy.deepcopy(CONTENT)},
            "previous_misp_event_uuid": previous, "ciphertext_sha256": DIGEST, **extra}


@pytest.fixture(autouse=True)
def caller_dir(monkeypatch, tmp_path):
    keys = tmp_path / "callers"
    keys.mkdir()
    monkeypatch.setenv("CALLER_PUBLIC_KEY_DIR", str(keys))
    yield keys


@pytest.fixture
def sharing(caller_dir):
    return FakeCaller(caller_dir, "org-a", "sharing")


def write(client, sharing, payload):  # noqa: F811
    return client.post(main.MISP_IMPORTS_PATH, json=payload, headers=sharing.headers("cti"))


def test_import_fidele_et_provenance(client, sharing):  # noqa: F811
    r = write(client, sharing, body())
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["already_imported"] is False
    assert result["misp_event_uuid"] == imports.import_event_uuid(ORG_A, ORG_B, PUB, 1)
    sent = CreatingMISP.created[0]
    assert sent["uuid"] == result["misp_event_uuid"] and sent["distribution"] == "0" and sent["published"] is False
    for key in ("info", "date", "threat_level_id", "analysis"):
        assert sent[key] == CONTENT["Event"][key]
    assert [(a["type"], a["value"], a["to_ids"]) for a in sent["Attribute"]] == [
        (a["type"], a["value"], a["to_ids"]) for a in CONTENT["Event"]["Attribute"]]
    assert {a["distribution"] for a in sent["Attribute"]} == {"5"}
    # Les UUID d'attributs du producteur ne sont jamais réutilisés tels quels.
    assert not {a["uuid"] for a in sent["Attribute"]} & {a["uuid"] for a in CONTENT["Event"]["Attribute"]}
    tags = {t["name"] for t in sent["Tag"]}
    assert {"tlp:amber", f'ztc:source-org="{ORG_B}"', f'ztc:publication="{PUB}"', 'ztc:version="1"',
            f'ztc:ciphertext-sha256="{DIGEST}"', 'ztc:source-tlp="amber"', 'ztc:source-misp-distribution="4"'} <= tags


def test_deux_demandes_un_seul_evenement(client, sharing):  # noqa: F811
    first = write(client, sharing, body()).json()
    second = write(client, sharing, body())
    assert second.status_code == 200 and second.json() == {**first, "already_imported": True}
    assert len(CreatingMISP.created) == 1


def test_nouvelle_version_evenement_distinct_lie(client, sharing):  # noqa: F811
    v1 = write(client, sharing, body()).json()["misp_event_uuid"]
    v2 = write(client, sharing, body(version=2, previous=v1)).json()["misp_event_uuid"]
    assert v1 != v2 and f'ztc:previous-event="{v1}"' in {t["name"] for t in CreatingMISP.created[1]["Tag"]}


def test_correction_et_reprise_preservent_les_annotations_locales(client, sharing):
    first = write(client, sharing, body()).json()["misp_event_uuid"]
    old = next(raw["Event"] for corpus in CreatingMISP.corpora.values() for raw in corpus if raw["Event"]["uuid"] == first)
    old["info"] = "Titre enrichi par le destinataire"
    old["Tag"].append({"name": "analyse-locale"})
    old["Attribute"].append({"uuid": "ed51313a-e9c0-4fe3-9842-ce9968d76d27", "type": "text", "value": "Observation locale"})
    preserved = copy.deepcopy(old)
    update = body(version=2, previous=first)
    update["plaintext"]["content"]["Event"]["Attribute"][0]["value"] = "corrected.example.org"
    second = write(client, sharing, update).json()["misp_event_uuid"]
    assert second != first and old == preserved
    assert f'ztc:previous-event="{first}"' in {tag["name"] for tag in CreatingMISP.created[-1]["Tag"]}
    assert write(client, sharing, update).json()["already_imported"] is True
    assert old == preserved and len(CreatingMISP.created) == 2


def test_panne_d_ecriture_puis_reprise_sans_doublon(client, sharing):  # noqa: F811
    CreatingMISP.add_outcome = "errors"
    failed = write(client, sharing, body())
    assert failed.status_code in (502, 503) and CreatingMISP.created == []
    CreatingMISP.add_outcome = "ok"
    ok = write(client, sharing, body())
    assert ok.status_code == 200 and ok.json()["already_imported"] is False and len(CreatingMISP.created) == 1
    assert write(client, sharing, body()).json()["already_imported"] is True


@pytest.mark.parametrize("mutate", [
    lambda b: b.pop("plaintext"),
    lambda b: b.update(extra=1),
    lambda b: b["plaintext"].update(schema="autre"),
    lambda b: b["plaintext"].update(version=0),
    lambda b: b["plaintext"].update(publication_id="x"),
    lambda b: b["plaintext"]["content"].pop("Event"),
    lambda b: b.update(previous_misp_event_uuid="pas-un-uuid"),
    lambda b: b.update(ciphertext_sha256="abc"),
])
def test_requete_invalide_aucune_ecriture(client, sharing, mutate):  # noqa: F811
    payload = body()
    mutate(payload)
    assert write(client, sharing, payload).status_code == 422 and CreatingMISP.created == []


def test_reserve_au_service_de_partage(client, gateway, caller_dir, tmp_path):  # noqa: F811
    for role in ("org_admin", "contributor"):
        r = client.post(main.MISP_IMPORTS_PATH, json=body(), headers=gateway.headers(role, "cti"))
        assert r.status_code in (401, 403)
    admin = FakeCaller(caller_dir, "org-a", "admin")
    assert client.post(main.MISP_IMPORTS_PATH, json=body(), headers=admin.headers("cti")).status_code in (401, 403)
    foreign = FakeCaller(tmp_path / "b-keys", "org-b", "sharing")
    assert client.post(main.MISP_IMPORTS_PATH, json=body(), headers=foreign.headers("cti")).status_code == 401
    assert CreatingMISP.created == []
