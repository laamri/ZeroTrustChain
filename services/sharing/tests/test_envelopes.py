"""SCRUM-32 / US-023 : enveloppes RSA-OAEP de la clé de paquet, tests A (producteur), B (destinataire), C (tiers).

Les clés RSA sont générées pendant les tests (aucune clé privée dans le dépôt de ce service) ; les
clés publiques passent par `directory.verify_entry`, comme celles de l'annuaire réel.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import envelopes as ev
from app import packets as pk
from app.directory import VerifiedKey, fingerprint, verify_entry
from app.envelopes import Envelope, EnvelopeError, KeyRing
from app.storage import PacketStore
from test_storage import ORG_B, ORG_C, PRODUCER, PUB, packet

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
ORG_D = "0x" + "d4" * 32


def _rsa(bits: int = 3072):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


@pytest.fixture(scope="module")
def keys():
    """Clés privées de test : A, B, C (génération en mémoire) et une ancienne clé de B."""
    return {"A": _rsa(), "B": _rsa(), "C": _rsa(), "B-old": _rsa()}


def entry(org_id: str, *pairs) -> dict:
    """Entrée d'annuaire `organization.schema.json` avec des clés (kid, clé privée, not_before)."""
    out = []
    for kid, private, not_before in pairs:
        public = private.public_key()
        pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        out.append({"kid": kid, "alg": "RSA-OAEP-256", "public_key_pem": pem, "fingerprint_sha256": fingerprint(public),
                    "not_before": not_before, "revoked_at": None})
    return {"org_id": org_id, "display_name": "Org", "status": "active", "encryption_keys": out}


@pytest.fixture(scope="module")
def verified(keys):
    return {
        "A": verify_entry(entry(PRODUCER, ("org-a-enc-2026", keys["A"], "2026-01-01T00:00:00Z")), PRODUCER, NOW),
        "B": verify_entry(entry(ORG_B, ("org-b-enc-2025", keys["B-old"], "2025-01-01T00:00:00Z"),
                                ("org-b-enc-2026", keys["B"], "2026-06-01T00:00:00Z")), ORG_B, NOW),
        "C": verify_entry(entry(ORG_C, ("org-c-enc-2026", keys["C"], "2026-01-01T00:00:00Z")), ORG_C, NOW),
    }


@pytest.fixture(scope="module")
def rings(keys):
    return {
        "A": KeyRing(PRODUCER, {"org-a-enc-2026": keys["A"]}),
        "B": KeyRing(ORG_B, {"org-b-enc-2025": keys["B-old"], "org-b-enc-2026": keys["B"]}),
        "C": KeyRing(ORG_C, {"org-c-enc-2026": keys["C"]}),
    }


@pytest.fixture(scope="module")
def sealed():
    return packet()


def wrap(sealed, verified, recipients=(ORG_B,), keys_for=None):
    keys_for = {o: verified[n] for o, n in ((ORG_B, "B"), (ORG_C, "C")) if o in recipients} if keys_for is None else keys_for
    return ev.wrap_for_draft(sealed.key, sealed.context, draft_recipients=list(recipients),
                             recipient_keys=keys_for, producer_key=verified["A"])


def by_org(envs):
    return {e.org_id: e for e in envs}


# ------------------------------------------------------------------ critère 1 : B oui, C non
def test_b_retrouve_la_cle_et_ouvre_le_paquet(sealed, verified, rings):
    envs = by_org(wrap(sealed, verified))
    assert set(envs) == {PRODUCER, ORG_B}
    key = rings["B"].unwrap(envs[ORG_B])
    assert key == sealed.key
    clear = pk.open_packet(sealed.blob, key, sealed.context, sealed.ciphertext_sha256)
    assert clear["publication_id"] == PUB


def test_c_ne_peut_rien_avec_ses_propres_secrets(sealed, verified, rings, keys):
    envs = by_org(wrap(sealed, verified))
    assert ORG_C not in envs
    for env in envs.values():
        with pytest.raises(EnvelopeError) as exc:
            rings["C"].unwrap(env)
        assert exc.value.code == "DECRYPT_FAILED"
    # Même en se faisant passer pour B (org_id et kid recopiés), la clé privée de C ne déballe rien.
    impostor = KeyRing(ORG_B, {"org-b-enc-2026": keys["C"]})
    with pytest.raises(EnvelopeError) as exc:
        impostor.unwrap(envs[ORG_B])
    assert exc.value.code == "DECRYPT_FAILED"


def test_enveloppe_porte_publication_version_et_version_de_cle(sealed, verified):
    env = by_org(wrap(sealed, verified))[ORG_B]
    assert (env.publication_id, env.version, env.kid, env.alg) == (PUB, 1, "org-b-enc-2026", "RSA-OAEP-256")
    assert len(env.wrapped_key) == 384
    entry_ = env.manifest_entry()
    assert set(entry_) == {"org_id", "kid", "alg", "wrapped_key"} and len(entry_["wrapped_key"]) == 512
    assert Envelope.from_manifest_entry(entry_, publication_id=PUB, version=1) == env


def test_aleas_distincts_a_chaque_enveloppement(sealed, verified):
    first, second = by_org(wrap(sealed, verified)), by_org(wrap(sealed, verified))
    assert first[ORG_B].wrapped_key != second[ORG_B].wrapped_key  # OAEP est probabiliste


# ------------------------------------------------------------------ critère 2 : refus sans clé partielle
def test_mauvaise_organisation_refusee(sealed, verified, rings):
    env = by_org(wrap(sealed, verified))[ORG_B]
    with pytest.raises(EnvelopeError) as exc:
        rings["A"].unwrap(env)  # A n'est pas l'organisation de cette enveloppe
    assert exc.value.code == "DECRYPT_FAILED"


def test_enveloppe_recopiee_vers_une_autre_publication_ou_version_refusee(sealed, verified, rings):
    env = by_org(wrap(sealed, verified))[ORG_B]
    for pub, version in ((PUB, 2), ("0x" + "b2" * 32, 1)):
        moved = Envelope(pub, version, env.org_id, env.kid, env.wrapped_key)
        with pytest.raises(EnvelopeError) as exc:
            rings["B"].unwrap(moved)
        assert exc.value.code == "DECRYPT_FAILED"


def test_mauvaise_version_de_cle_refusee(sealed, verified, rings):
    env = by_org(wrap(sealed, verified))[ORG_B]
    for kid in ("org-b-enc-2025", "org-b-enc-2030"):
        with pytest.raises(EnvelopeError) as exc:
            rings["B"].unwrap(Envelope(PUB, 1, ORG_B, kid, env.wrapped_key))
        assert exc.value.code == "DECRYPT_FAILED"


@pytest.mark.parametrize("position", [0, 191, 383])
def test_enveloppe_alteree_refusee_sans_cle_partielle(sealed, verified, rings, position):
    env = by_org(wrap(sealed, verified))[ORG_B]
    damaged = bytearray(env.wrapped_key)
    damaged[position] ^= 0x01
    with pytest.raises(EnvelopeError) as exc:
        rings["B"].unwrap(Envelope(PUB, 1, ORG_B, env.kid, bytes(damaged)))
    assert exc.value.code == "DECRYPT_FAILED"
    assert exc.value.message == "enveloppe inutilisable"  # même message pour toutes les causes


def test_messages_ne_contiennent_pas_la_cle(sealed, verified, rings):
    env = by_org(wrap(sealed, verified))[ORG_B]
    material = sealed.key.material()
    with pytest.raises(EnvelopeError) as exc:
        rings["C"].unwrap(env)
    text = str(exc.value) + repr(env) + repr(rings["B"])
    for form in (material.hex(), base64.b64encode(material).decode(), base64.urlsafe_b64encode(material).decode()):
        assert form not in text


# ------------------------------------------------------------------ critère 3 : récupération producteur
def test_producteur_recupere_la_cle_depuis_le_stockage(tmp_path, sealed, verified, rings):
    store = PacketStore(tmp_path / "data")
    ev.store_sealed(store, sealed, wrap(sealed, verified))
    meta = json.loads(next((tmp_path / "data").rglob("meta.json")).read_text("utf-8"))
    assert meta["envelope_kids"] == {ORG_B: "org-b-enc-2026", PRODUCER: "org-a-enc-2026"}
    disk = b"".join(p.read_bytes() for p in (tmp_path / "data").rglob("*") if p.is_file())
    assert sealed.key.material() not in disk  # aucune clé AES en clair persistée
    key = rings["A"].unwrap(ev.load_envelope(store, PUB, 1, PRODUCER))
    assert key == sealed.key
    assert pk.open_packet(store.get(PUB, 1).blob, key, sealed.context, sealed.ciphertext_sha256)["version"] == 1


def test_le_stockage_ne_rend_que_l_enveloppe_demandee(tmp_path, sealed, verified, rings):
    store = PacketStore(tmp_path / "data")
    ev.store_sealed(store, sealed, wrap(sealed, verified))
    assert rings["B"].unwrap(ev.load_envelope(store, PUB, 1, ORG_B)) == sealed.key
    with pytest.raises(Exception) as exc:
        ev.load_envelope(store, PUB, 1, ORG_C)
    assert getattr(exc.value, "code", None) == "ACCESS_DENIED"


def test_enveloppe_du_producteur_obligatoire_au_stockage(tmp_path, sealed, verified):
    envs = [e for e in wrap(sealed, verified) if e.org_id != PRODUCER]
    with pytest.raises(EnvelopeError):
        ev.store_sealed(PacketStore(tmp_path / "data"), sealed, envs)


# ------------------------------------------------------------------ critère 4 : clés non authentifiées
def test_cle_non_issue_de_l_annuaire_refusee(sealed, verified, keys):
    raw = keys["B"].public_key()  # clé brute, pas une VerifiedKey
    with pytest.raises(EnvelopeError) as exc:
        wrap(sealed, verified, keys_for={ORG_B: raw})
    assert exc.value.code == "VALIDATION_FAILED"


def test_cle_dont_l_empreinte_ne_correspond_pas_refusee(sealed, verified, keys):
    forged = VerifiedKey(ORG_B, "B", "org-b-enc-2026", verified["B"].fingerprint_sha256, keys["C"].public_key())
    with pytest.raises(EnvelopeError):
        wrap(sealed, verified, keys_for={ORG_B: forged})


def test_cle_sans_materiel_public_refusee(sealed, verified):
    bare = VerifiedKey(ORG_B, "B", "org-b-enc-2026", "0x" + "e" * 64)  # forme de US-021 sans clé publique
    with pytest.raises(EnvelopeError):
        wrap(sealed, verified, keys_for={ORG_B: bare})


def test_cle_rsa_2048_refusee(sealed, verified):
    small = _rsa(2048).public_key()
    key = VerifiedKey(ORG_B, "B", "org-b-enc-2026", fingerprint(small), small)
    with pytest.raises(EnvelopeError):
        wrap(sealed, verified, keys_for={ORG_B: key})


def test_cle_d_une_autre_organisation_refusee(sealed, verified):
    with pytest.raises(EnvelopeError):
        wrap(sealed, verified, keys_for={ORG_B: verified["C"]})


def test_destinataire_absent_du_brouillon_refuse(sealed, verified):
    with pytest.raises(EnvelopeError) as exc:
        wrap(sealed, verified, recipients=(ORG_B,), keys_for={ORG_B: verified["B"], ORG_C: verified["C"]})
    assert exc.value.code == "VALIDATION_FAILED"


def test_destinataire_du_brouillon_sans_cle_refuse_tout(sealed, verified):
    with pytest.raises(EnvelopeError):
        wrap(sealed, verified, recipients=(ORG_B, ORG_C), keys_for={ORG_B: verified["B"]})


@pytest.mark.parametrize("recipients", [(), (ORG_B, ORG_B), (PRODUCER,), ("0xABC",)])
def test_liste_de_destinataires_invalide(sealed, verified, recipients):
    with pytest.raises(EnvelopeError):
        ev.wrap_for_draft(sealed.key, sealed.context, draft_recipients=list(recipients),
                          recipient_keys={}, producer_key=verified["A"])


def test_cle_producteur_non_authentifiee_refusee(sealed, verified):
    with pytest.raises(EnvelopeError):
        ev.wrap_for_draft(sealed.key, sealed.context, draft_recipients=[ORG_B],
                          recipient_keys={ORG_B: verified["B"]}, producer_key=verified["B"])


# ------------------------------------------------------------------ anciennes versions de clés
def test_annuaire_retient_la_cle_la_plus_recente(verified):
    assert verified["B"].kid == "org-b-enc-2026"


def test_ancienne_enveloppe_reste_lisible_apres_renouvellement(sealed, verified, rings):
    old = VerifiedKey(ORG_B, "B", "org-b-enc-2025", fingerprint(rings["B"]._keys["org-b-enc-2025"].public_key()),
                      rings["B"]._keys["org-b-enc-2025"].public_key())
    env = by_org(wrap(sealed, verified, keys_for={ORG_B: old}))[ORG_B]
    assert env.kid == "org-b-enc-2025"
    assert rings["B"].unwrap(env) == sealed.key


def test_rotation_versioned_directory_selects_new_key_without_rewriting_old_envelope(tmp_path, sealed, verified, rings, keys):
    # Exercise the real append-only directory persistence and existing wrapping code together.
    # Minimal sharing-only images omit the admin package; the repository CI runs
    # this integration explicitly with both services present.
    DirectoryStore = pytest.importorskip('services.admin.app.directory.store').DirectoryStore
    directory = DirectoryStore(tmp_path / 'rotation.sqlite3')
    def record(kid, name, stamp):
        public = keys[name].public_key()
        return {'org_id': ORG_B, 'kid': kid, 'alg': 'RSA-OAEP-256', 'modulus_bits': 3072,
                'public_key_pem': public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                'fingerprint_sha256': fingerprint(public), 'not_before': stamp,
                'publisher_account': '0x'+'b'*40}
    old = record('org-b-enc-2025','B-old','2025-01-01T00:00:00Z')
    new = record('org-b-enc-2026','B','2026-06-01T00:00:00Z')
    def selected():
        return verify_entry({'org_id':ORG_B,'display_name':'B','status':'active',
                             'encryption_keys':[directory.current(ORG_B)]}, ORG_B, NOW)
    directory.declare(ORG_B, '/keys', 'first', 'first-hash', lambda: old)
    old_env = by_org(wrap(sealed, verified, keys_for={ORG_B:selected()}))[ORG_B]
    directory.declare(ORG_B, '/keys', 'rotate', 'rotation-hash', lambda: new, old['kid'])
    new_env = by_org(wrap(sealed, verified, keys_for={ORG_B:selected()}))[ORG_B]
    assert (old_env.kid,new_env.kid) == (old['kid'],new['kid'])
    assert directory.read(ORG_B,old['kid']) == old
    assert rings['B'].unwrap(old_env) == rings['B'].unwrap(new_env) == sealed.key
    with pytest.raises(EnvelopeError):
        KeyRing(ORG_B, {new['kid']:keys['B']}).unwrap(old_env)


def test_trousseau_charge_depuis_un_dossier(tmp_path, keys):
    for kid, name in (("org-b-enc-2025", "B-old"), ("org-b-enc-2026", "B")):
        (tmp_path / f"{kid}.pem").write_bytes(keys[name].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "README.txt").write_text("ignoré")
    ring = KeyRing.from_directory(ORG_B, tmp_path)
    assert ring.kids == ["org-b-enc-2025", "org-b-enc-2026"]
    assert "BEGIN" not in repr(ring)


def test_trousseau_vide_refuse(tmp_path):
    with pytest.raises(EnvelopeError):
        KeyRing.from_directory(ORG_B, tmp_path)


def test_label_conforme_au_contrat():
    assert ev.label(PUB, 3, ORG_B) == f"CTI-SHARE/v1|key|{PUB}|3|{ORG_B}".encode()
    with pytest.raises(pk.PacketError):
        ev.label(PUB, 0, ORG_B)


# ------------------------------------------------------------------ vecteurs du contrat (dépôt seulement)
_VECTORS = None
for _parent in __import__("pathlib").Path(__file__).resolve().parents:
    if (_parent / "Docs/contracts/v1/crypto/vectors/packet-v1.json").exists():
        _VECTORS = _parent / "Docs/contracts/v1/crypto/vectors"
        break


@pytest.mark.skipif(_VECTORS is None, reason="vecteurs du contrat absents (image du service)")
def test_vecteurs_du_contrat_b_ouvre_c_refuse():
    data = json.loads((_VECTORS / "packet-v1.json").read_text("utf-8"))
    inputs = data["inputs"]

    def ring(name, org_id, kid):
        pem = (_VECTORS / data["test_keys"][name]["private_pem"]).read_bytes()
        return KeyRing(org_id, {kid: serialization.load_pem_private_key(pem, password=None)})

    expected = bytes.fromhex(inputs["aes_key_hex"])
    for raw in data["envelopes"]:
        env = Envelope.from_manifest_entry({k: raw[k] for k in ("org_id", "kid", "alg", "wrapped_key")},
                                           publication_id=inputs["publication_id"], version=inputs["version"])
        assert ev.label(env.publication_id, env.version, env.org_id).decode() == raw["oaep_label"]
        name = "A" if env.org_id == inputs["producer_org_id"] else "B"
        assert ring(name, env.org_id, env.kid).unwrap(env).material() == expected
        with pytest.raises(EnvelopeError):
            ring("C", env.org_id, env.kid).unwrap(env)
