"""Tests US-034 : observations, confiance justifiée, références et ATT&CK sur un événement local."""
from __future__ import annotations

import copy
import uuid
from datetime import date

import pytest

from app import enrichment, main
from tests.test_creation import VALID, CreatingMISP, client, gateway, post  # noqa: F401 (fixtures)
from tests.test_events import KNOWN_UUID, ORG_B, FakeMISP

FOREIGN_UUID = "9c1b2a3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d"

BODY = {
    "observations": [{"text": "Courriels reçus par 14 employés du service paie.", "observed_on": "2026-12-01"}],
    "confidence": {"level": "moderee", "justification": "Deux signalements concordants, pas d'analyse de la charge."},
    "references": ["https://intranet.example/incidents/42"],
    "techniques": [{"id": "t1566.002", "justification": "Le courriel contient un lien vers le faux portail de paie."}],
}


class EnrichingMISP(CreatingMISP):
    added: list[dict] = []
    fail_after: int | None = None

    def add_attribute(self, event_uuid, attribute, pythonify=False):
        if type(self).fail_after is not None and len(type(self).added) >= type(self).fail_after:
            return {"errors": (500, "internal error")}
        for raw in self.corpora[self.url]:
            if raw["Event"]["uuid"] == event_uuid:
                if any(a["uuid"] == attribute["uuid"] for a in raw["Event"]["Attribute"]):
                    return {"errors": (403, "duplicate")}
                raw["Event"]["Attribute"].append(copy.deepcopy(attribute))
                type(self).added.append(copy.deepcopy(attribute))
                return {"Attribute": copy.deepcopy(attribute)}
        return {"errors": (404, "Invalid event")}


@pytest.fixture
def enriching(client, monkeypatch):  # noqa: F811
    from app import misp
    monkeypatch.setattr(misp, "PyMISP", EnrichingMISP)
    foreign = copy.deepcopy(FakeMISP.corpora[next(iter(FakeMISP.corpora))][0])
    foreign["Event"].update({"uuid": FOREIGN_UUID, "Orgc": {"name": "ORGNAME-B"}})
    EnrichingMISP.corpora[next(iter(EnrichingMISP.corpora))].append(foreign)
    EnrichingMISP.added = []
    EnrichingMISP.fail_after = None
    return client


def enrich(client, gateway, event_uuid, body, *, key=None, role="contributor"):  # noqa: F811
    headers = gateway.headers(role, "cti")
    headers["Idempotency-Key"] = key or str(uuid.uuid4())
    return client.post(main.ENRICHMENTS_PATH.replace("{event_uuid}", event_uuid), json=body, headers=headers)


def test_enrichissement_relu_dans_la_fiche(enriching, gateway):
    response = enrich(enriching, gateway, KNOWN_UUID, BODY)
    assert response.status_code == 201, response.text
    assert response.json()["added"] == 4
    added = EnrichingMISP.added
    assert {a["to_ids"] for a in added} == {False} and {a["distribution"] for a in added} == {"5"}
    detail = enriching.get(main.EVENT_PATH.replace("{event_uuid}", KNOWN_UUID), headers=gateway.headers("reader", "cti"))
    context = detail.json()["context"]
    assert context["observations"] == [{"text": BODY["observations"][0]["text"], "observed_on": "2026-12-01"}]
    assert context["confidence"] == {"level": "moderee", "justification": BODY["confidence"]["justification"]}
    assert context["references"] == BODY["references"]
    technique = context["techniques"][0]
    assert technique["id"] == "T1566.002" and technique["name"] == "Spearphishing Link"
    assert technique["dataset"] == "mitre-attack-enterprise@15.1r1"
    assert technique["justification"] == BODY["techniques"][0]["justification"]
    # Restrictions de l'événement inchangées.
    assert detail.json()["restrictions"]["distribution"] == "0"


def test_confiance_absente_non_presentee_comme_certaine(enriching, gateway):
    body = {"observations": BODY["observations"]}
    context = enrich(enriching, gateway, KNOWN_UUID, body).json()["context"]
    assert context["confidence"] is None


@pytest.mark.parametrize("change, pointer", [
    ({"techniques": [{"id": "T9999", "justification": "justification suffisante"}]}, "/techniques/0/id"),
    ({"techniques": [{"id": "T1566.002"}]}, "/techniques/0/justification"),
    ({"techniques": [{"id": "T1566.002", "justification": "court"}]}, "/techniques/0/justification"),
    ({"confidence": {"level": "certaine", "justification": "justification suffisante"}}, "/confidence/level"),
    ({"confidence": {"level": "elevee"}}, "/confidence/justification"),
    ({"references": ["javascript:alert(1)"]}, "/references/0"),
    ({"observations": [{"text": "x", "observed_on": "2999-01-01"}]}, "/observations/0/observed_on"),
    ({"distribution": "3"}, "/distribution"),
    ({"tlp": "clear"}, "/tlp"),
])
def test_refus_avant_tout_ajout(enriching, gateway, change, pointer):
    response = enrich(enriching, gateway, KNOWN_UUID, {**BODY, **change})
    assert response.status_code == 422, response.text
    assert pointer in {e["pointer"] for e in response.json()["errors"]}
    assert EnrichingMISP.added == []


def test_corps_vide_refuse(enriching, gateway):
    assert enrich(enriching, gateway, KNOWN_UUID, {}).status_code == 422


@pytest.mark.parametrize("role", ["reader", "coordinator"])
def test_roles_non_habilites(enriching, gateway, role):
    assert enrich(enriching, gateway, KNOWN_UUID, BODY, role=role).status_code == 403
    assert EnrichingMISP.added == []


def test_evenement_d_une_autre_organisation_non_modifiable(enriching, gateway):
    response = enrich(enriching, gateway, FOREIGN_UUID, BODY)
    assert response.status_code == 403 and response.json()["code"] == "ACCESS_DENIED"
    assert EnrichingMISP.added == []
    detail = enriching.get(main.EVENT_PATH.replace("{event_uuid}", FOREIGN_UUID), headers=gateway.headers("reader", "cti"))
    assert detail.json()["editable"] is False


def test_jeton_de_b_refuse(enriching, tmp_path):
    from ztc_auth.testing import FakeGateway
    other = FakeGateway(tmp_path / "gw-b", "org-b", ORG_B)
    assert enrich(enriching, other, KNOWN_UUID, BODY).status_code in (401, 403)


def test_evenement_absent(enriching, gateway):
    assert enrich(enriching, gateway, str(uuid.uuid4()), BODY).status_code == 404


def test_reprise_sans_doublon_et_apres_echec_partiel(enriching, gateway):
    key = str(uuid.uuid4())
    EnrichingMISP.fail_after = 2
    assert enrich(enriching, gateway, KNOWN_UUID, BODY, key=key).status_code in (502, 503)
    assert len(EnrichingMISP.added) == 2
    EnrichingMISP.fail_after = None
    second = enrich(enriching, gateway, KNOWN_UUID, BODY, key=key)
    assert second.status_code == 201 and second.json()["added"] == 2
    third = enrich(enriching, gateway, KNOWN_UUID, BODY, key=key)
    assert third.status_code == 200 and third.json()["replayed"] is True
    assert len(EnrichingMISP.added) == 4


def test_meme_cle_autre_contenu(enriching, gateway):
    key = str(uuid.uuid4())
    enrich(enriching, gateway, KNOWN_UUID, BODY, key=key)
    response = enrich(enriching, gateway, KNOWN_UUID, {"observations": BODY["observations"]}, key=key)
    assert response.status_code == 409 and response.json()["code"] == "IDEMPOTENCY_CONFLICT"


def test_enrichir_un_evenement_cree_localement(enriching, gateway):
    created = post(enriching, gateway, VALID).json()["uuid"]
    assert enrich(enriching, gateway, created, BODY).status_code == 201


def test_liste_attack_figee(enriching, gateway):
    body = enriching.get(main.ATTACK_PATH, headers=gateway.headers("reader", "cti")).json()
    assert body["dataset"] == "mitre-attack-enterprise" and body["version"] == "15.1"
    ids = [t["id"] for t in body["techniques"]]
    assert "T1566.002" in ids and ids == sorted(ids)


def test_jeu_attack_coherent():
    attack = enrichment.attack_set()
    for tid in attack.techniques:
        assert tid[0] == "T" and tid[1:5].isdigit()
        if "." in tid:
            assert tid.split(".")[0] in attack.techniques, tid


def test_parse_conserve_la_version_et_n_auto_associe_rien():
    attributes = enrichment.parse_enrichment({"observations": [{"text": "IP 198.51.100.4 vue en scan"}]}, today=date(2026, 12, 9))
    assert len(attributes) == 1 and attributes[0]["comment"] == "ztc:observation"


def test_client_misp_reutilise_puis_oublie_apres_erreur(enriching, gateway):
    from app import misp
    opened = []
    original = EnrichingMISP.__init__

    def counting(self, url, key, **kwargs):
        opened.append(url)
        original(self, url, key, **kwargs)

    EnrichingMISP.__init__ = counting
    try:
        for _ in range(3):
            enriching.get(main.EVENT_PATH.replace("{event_uuid}", KNOWN_UUID), headers=gateway.headers("reader", "cti"))
        assert len(opened) == 1
        EnrichingMISP.outcome = "errors"
        enriching.get(main.EVENT_PATH.replace("{event_uuid}", KNOWN_UUID), headers=gateway.headers("reader", "cti"))
        EnrichingMISP.outcome = "ok"
        enriching.get(main.EVENT_PATH.replace("{event_uuid}", KNOWN_UUID), headers=gateway.headers("reader", "cti"))
        assert len(opened) == 2
    finally:
        EnrichingMISP.__init__ = original
    assert misp.PyMispAdapter.CLIENT_TTL_SECONDS <= 300

def test_element_deja_documente_non_duplique(enriching, gateway):
    assert enrich(enriching, gateway, KNOWN_UUID, BODY).status_code == 201
    again = enrich(enriching, gateway, KNOWN_UUID, BODY)  # autre clé, même contenu
    assert again.status_code == 200 and again.json()["added"] == 0
    assert len(EnrichingMISP.added) == 4