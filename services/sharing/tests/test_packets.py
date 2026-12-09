"""SCRUM-31 / US-022 : paquet chiffré CTI1 et empreinte (aucun réseau, aucun disque).

Fixtures croisées : vecteur `Docs/contracts/v1/crypto/vectors/packet-v1.json`, produit par la
référence `tools/contracts/ctishare_crypto.py` ; interopérabilité directe avec cette référence
quand elle est disponible (dépôt), sinon les octets du vecteur suffisent (image Docker).
"""
from __future__ import annotations

import base64
import builtins
import copy
import hashlib
import importlib.util
import io
import json
import logging
import os
import pickle
import socket
import sys
from pathlib import Path

import pytest

from app import packets as pk
from app import schemas

_HERE = Path(__file__).resolve()
ROOT = _HERE.parents[3] if len(_HERE.parents) > 3 else _HERE.parent  # dépôt, ou image (/app)


def vectors_dir() -> Path:
    env = os.environ.get("ZTC_CRYPTO_VECTORS_DIR", "").strip()
    return Path(env) if env else ROOT / "Docs" / "contracts" / "v1" / "crypto" / "vectors"


VECTOR = json.loads((vectors_dir() / "packet-v1.json").read_text(encoding="utf-8"))
INPUTS, DERIVED = VECTOR["inputs"], VECTOR["derived"]
NEGATIVE = {case["id"]: case for case in VECTOR["negative_cases"]}
CTX = pk.PacketContext(INPUTS["publication_id"], INPUTS["version"], INPUTS["producer_org_id"])
VECTOR_KEY = pk.ContentKey(bytes.fromhex(INPUTS["aes_key_hex"]))
VECTOR_FILE = base64.urlsafe_b64decode(DERIVED["file_b64"] + "=" * (-len(DERIVED["file_b64"]) % 4))
OTHER_ORG = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"


def plaintext(**overrides) -> dict:
    obj = copy.deepcopy(INPUTS["plaintext_object"])
    obj.update(overrides)
    return obj


def b64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_reference():
    path = ROOT / "tools" / "contracts" / "ctishare_crypto.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location("ctishare_crypto_ref", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# =========================================================================== CA1 : instantané exact
def test_vecteur_octets_identiques_a_la_reference():
    clear = pk.canonical_json(INPUTS["plaintext_object"])
    assert hashlib.sha256(clear).hexdigest() == DERIVED["plaintext_jcs_utf8_sha256"]
    assert len(clear) == DERIVED["plaintext_len"]
    assert CTX.aad().decode() == DERIVED["aad"]
    blob = pk.seal(clear, VECTOR_KEY, bytes.fromhex(INPUTS["nonce_hex"]), CTX)
    assert blob == VECTOR_FILE and len(blob) == DERIVED["file_len"]
    assert pk.fingerprint(blob) == DERIVED["ciphertext_sha256"]


def test_vecteur_dechiffre_donne_l_instantane_exact():
    obj = pk.open_packet(VECTOR_FILE, VECTOR_KEY, CTX, expected_sha256=DERIVED["ciphertext_sha256"])
    assert obj == INPUTS["plaintext_object"]
    assert pk.canonical_json(obj) == pk.canonical_json(INPUTS["plaintext_object"])


def test_preparation_puis_ouverture_redonne_l_instantane_exact():
    sealed = pk.prepare(plaintext(), CTX)
    back = pk.open_packet(sealed.blob, sealed.key, CTX, expected_sha256=sealed.ciphertext_sha256)
    assert back == INPUTS["plaintext_object"]
    assert pk.canonical_json(back) == pk.canonical_json(INPUTS["plaintext_object"])


def test_caracteres_non_ascii_preserves():
    obj = plaintext()
    obj["content"]["Event"]["info"] = "Hameçonnage — « test » 日本語 🚩"
    sealed = pk.prepare(obj, CTX)
    assert pk.open_packet(sealed.blob, sealed.key, CTX)["content"]["Event"]["info"] == obj["content"]["Event"]["info"]


def test_interoperabilite_avec_la_reference():
    ref = load_reference()
    if ref is None:
        pytest.skip("référence tools/contracts absente (image) : couverte par le vecteur")
    sealed = pk.prepare(plaintext(), CTX)
    clear = ref.open_package(sealed.blob, sealed.key.material(), ref.package_aad(*CTX.__dict__.values()))
    assert clear == pk.canonical_json(INPUTS["plaintext_object"])
    assert ref.package_ciphertext_hash(sealed.blob) == sealed.ciphertext_sha256
    other = ref.seal_package(clear, os.urandom(32), os.urandom(12), CTX.aad())
    assert pk.check_format(other) is None


# =========================================================================== CA2 : aléa jamais réutilisé
def test_deux_preparations_n_ont_ni_meme_cle_ni_meme_nonce():
    runs = [pk.prepare(plaintext(), CTX) for _ in range(300)]
    keys = {r.key.material() for r in runs}
    nonces = {r.blob[4:16] for r in runs}
    assert len(keys) == len(nonces) == len({r.blob for r in runs}) == len({r.ciphertext_sha256 for r in runs}) == 300
    assert all(len(k) == 32 for k in keys) and all(len(n) == 12 for n in nonces)


def test_generateur_defaillant_refuse(monkeypatch):
    stuck = os.urandom(32)
    monkeypatch.setattr(pk, "_random", lambda n: stuck[:n])
    pk.prepare(plaintext(), CTX)
    with pytest.raises(pk.PacketError) as exc:
        pk.prepare(plaintext(), CTX)
    assert exc.value.code == "VALIDATION_FAILED" and "aléa" in exc.value.message


def test_aleas_de_mauvaise_taille_refuses(monkeypatch):
    monkeypatch.setattr(pk, "_random", lambda n: os.urandom(n - 1))
    with pytest.raises(pk.PacketError):
        pk.prepare(plaintext(), CTX)


# =========================================================================== CA3 : altération, clé, contexte
def test_chaque_octet_altere_est_refuse():
    sealed = pk.prepare(plaintext(), CTX)
    for offset in range(sealed.size):
        tampered = bytearray(sealed.blob)
        tampered[offset] ^= 0x01
        with pytest.raises(pk.PacketError) as exc:
            pk.open_packet(bytes(tampered), sealed.key, CTX)
        assert exc.value.code == ("FORMAT_INVALID" if offset < 4 else "DECRYPT_FAILED"), offset
        with pytest.raises(pk.PacketError) as exc:
            pk.open_packet(bytes(tampered), sealed.key, CTX, expected_sha256=sealed.ciphertext_sha256)
        assert exc.value.code == "HASH_MISMATCH", offset


def test_vecteur_negatif_octet_modifie():
    tampered = b64u(NEGATIVE["NEG-PKT-01"]["file_b64"])
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(tampered, VECTOR_KEY, CTX, expected_sha256=DERIVED["ciphertext_sha256"])
    assert exc.value.code == "HASH_MISMATCH"
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(tampered, VECTOR_KEY, CTX)
    assert exc.value.code == "DECRYPT_FAILED"


def test_vecteur_negatif_mauvaise_version_de_contexte():
    wrong = pk.PacketContext(INPUTS["publication_id"], 2, INPUTS["producer_org_id"])
    assert wrong.aad().decode() == NEGATIVE["NEG-PKT-02"]["aad"]
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(VECTOR_FILE, VECTOR_KEY, wrong)
    assert exc.value.code == "DECRYPT_FAILED"


@pytest.mark.parametrize("context", [
    pk.PacketContext("0x" + "11" * 32, 1, INPUTS["producer_org_id"]),     # autre publication
    pk.PacketContext(INPUTS["publication_id"], 1, OTHER_ORG),            # autre producteur
    pk.PacketContext(INPUTS["publication_id"], 65535, INPUTS["producer_org_id"]),
])
def test_mauvais_contexte_refuse(context):
    sealed = pk.prepare(plaintext(), CTX)
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(sealed.blob, sealed.key, context)
    assert exc.value.code == "DECRYPT_FAILED"


def test_mauvaise_cle_refusee():
    sealed = pk.prepare(plaintext(), CTX)
    other = pk.prepare(plaintext(), CTX)
    for key in (other.key, VECTOR_KEY, pk.ContentKey(bytes(32))):
        with pytest.raises(pk.PacketError) as exc:
            pk.open_packet(sealed.blob, key, CTX)
        assert exc.value.code == "DECRYPT_FAILED"
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(sealed.blob, sealed.key.material(), CTX)  # octets bruts au lieu d'une ContentKey
    assert exc.value.code == "DECRYPT_FAILED"


@pytest.mark.parametrize("blob,code", [
    (b"", "FORMAT_INVALID"),
    (b"CTI1" + bytes(12) + bytes(16), "FORMAT_INVALID"),                 # tronqué : aucun octet chiffré
    (b"CTI2" + bytes(40), "FORMAT_INVALID"),                             # version de format inconnue
    (b"PK\x03\x04" + bytes(40), "FORMAT_INVALID"),                        # autre format
    (b"CTI1" + bytes(pk.MAX_PACKET_BYTES), "PAYLOAD_TOO_LARGE"),
], ids=["vide", "tronque", "version-inconnue", "autre-format", "trop-grand"])
def test_formats_et_tailles_refuses(blob, code):
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(blob, VECTOR_KEY, CTX)
    assert exc.value.code == code


def test_version_de_format_inconnue_message_explicite():
    with pytest.raises(pk.PacketError) as exc:
        pk.check_format(b"CTI9" + bytes(40))
    assert "version" in exc.value.message


def test_empreinte_attendue_mal_formee():
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(VECTOR_FILE, VECTOR_KEY, CTX, expected_sha256="126f4ffa")
    assert exc.value.code == "VALIDATION_FAILED"


def _seal_raw(clear: bytes, context=CTX) -> bytes:
    return pk.seal(clear, VECTOR_KEY, os.urandom(12), context)


@pytest.mark.parametrize("clear", [
    b'{"version": 1}',                                                        # non canonique
    b'{"a":1,"a":2}',                                                         # clé dupliquée
    b'{"a":1.5}',                                                             # flottant
    b"\xff\xfe",                                                               # non UTF-8
    b"[1,2]",                                                                  # pas un objet
], ids=["non-canonique", "cle-dupliquee", "flottant", "non-utf8", "pas-objet"])
def test_clair_dechiffre_invalide_refuse(clear):
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(_seal_raw(clear), VECTOR_KEY, CTX)
    assert exc.value.code == "FORMAT_INVALID"


def test_contexte_du_clair_different_de_l_aad_refuse():
    clear = pk.canonical_json(plaintext(version=2))
    with pytest.raises(pk.PacketError) as exc:
        pk.open_packet(_seal_raw(clear), VECTOR_KEY, CTX)
    assert exc.value.code == "FORMAT_INVALID" and "contexte" in exc.value.message


# =========================================================================== validation des entrées
@pytest.mark.parametrize("obj", [
    plaintext(version=2),                          # contexte différent
    plaintext(producer_org_id=OTHER_ORG),
    plaintext(schema="cti-share/plaintext/v2"),    # version de schéma inconnue
    plaintext(extra="x"),                          # champ inconnu
    {**plaintext(), "content": {"profile": "autre"}},
])
def test_preparation_refusee_si_clair_non_conforme(obj):
    with pytest.raises(pk.PacketError) as exc:
        pk.prepare(obj, CTX)
    assert exc.value.code == "VALIDATION_FAILED"


def test_flottant_refuse_a_la_serialisation():
    with pytest.raises(pk.PacketError):
        pk.canonical_json({"a": 1.0})
    with pytest.raises(pk.PacketError):
        pk.canonical_json({1: "x"})


@pytest.mark.parametrize("args", [
    ("0x12", 1, INPUTS["producer_org_id"]),
    (INPUTS["publication_id"].upper(), 1, INPUTS["producer_org_id"]),
    (INPUTS["publication_id"], 0, INPUTS["producer_org_id"]),
    (INPUTS["publication_id"], 65536, INPUTS["producer_org_id"]),
    (INPUTS["publication_id"], True, INPUTS["producer_org_id"]),
    (INPUTS["publication_id"], "1", INPUTS["producer_org_id"]),
])
def test_contexte_invalide_refuse(args):
    with pytest.raises(pk.PacketError) as exc:
        pk.PacketContext(*args)
    assert exc.value.code == "VALIDATION_FAILED"


def test_tailles_de_cle_et_nonce_refusees():
    with pytest.raises(pk.PacketError):
        pk.ContentKey(bytes(16))
    with pytest.raises(pk.PacketError):
        pk.seal(b"{}", VECTOR_KEY, bytes(8), CTX)
    with pytest.raises(pk.PacketError):
        pk.seal(b"", VECTOR_KEY, bytes(12), CTX)
    with pytest.raises(pk.PacketError) as exc:
        pk.seal(b"x" * (pk.MAX_PLAINTEXT_BYTES + 1), VECTOR_KEY, bytes(12), CTX)
    assert exc.value.code == "PAYLOAD_TOO_LARGE"


# =========================================================================== CA4 : empreinte, aucune clé persistée
def test_empreinte_egale_au_hash_du_fichier_final(tmp_path):
    sealed = pk.prepare(plaintext(), CTX)
    path = tmp_path / "paquet.cti1"
    path.write_bytes(sealed.blob)  # écrit par l'appelant (US-024), pas par le module
    assert "0x" + hashlib.sha256(path.read_bytes()).hexdigest() == sealed.ciphertext_sha256
    assert sealed.size == path.stat().st_size == len(sealed.blob)


def test_aucun_disque_ni_reseau_pendant_preparation_et_ouverture(monkeypatch):
    schemas.validator(pk.PLAINTEXT_SCHEMA)  # schémas chargés avant (lecture du contrat, pas d'écriture)

    def forbidden(*args, **kwargs):
        raise AssertionError("accès disque ou réseau interdit")

    for target, name in ((builtins, "open"), (io, "open"), (os, "open"), (socket, "socket"),
                         (socket, "create_connection")):
        monkeypatch.setattr(target, name, forbidden)
    sealed = pk.prepare(plaintext(), CTX)
    assert pk.open_packet(sealed.blob, sealed.key, CTX, sealed.ciphertext_sha256)["version"] == 1


def test_cle_jamais_exposee(caplog):
    with caplog.at_level(logging.DEBUG):
        sealed = pk.prepare(plaintext(), CTX)
        try:
            pk.open_packet(sealed.blob[:-1] + b"\x00", sealed.key, CTX)
        except pk.PacketError as exc:
            error_text = str(exc)
    secret = sealed.key.material()
    exposed = caplog.text + repr(sealed) + str(sealed) + repr(sealed.key) + str(sealed.key) + error_text
    for form in (secret.hex(), secret.hex().upper(), base64.b64encode(secret).decode(),
                 base64.urlsafe_b64encode(secret).decode().rstrip("=")):
        assert form not in exposed
    assert secret not in sealed.blob  # la clé n'est pas dans le fichier
    for attempt in (lambda: pickle.dumps(sealed.key), lambda: pickle.dumps(sealed),
                    lambda: copy.copy(sealed.key), lambda: copy.deepcopy(sealed.key)):
        with pytest.raises(TypeError):
            attempt()
    assert not hasattr(sealed.key, "__dict__")


def test_messages_d_erreur_sans_contenu():
    obj = plaintext()
    obj["content"]["Event"]["Attribute"][0]["value"] = "ioc-secret.example.com"
    obj["extra"] = "ioc-secret.example.com"
    with pytest.raises(pk.PacketError) as exc:
        pk.prepare(obj, CTX)
    assert "ioc-secret" not in str(exc.value)


def test_module_sans_dependance_reseau():
    source = Path(pk.__file__).read_text(encoding="utf-8")
    for forbidden in ("import socket", "import httpx", "import requests", "urllib", "open("):
        assert forbidden not in source
    assert "Cipher(" not in source and "modes." not in source  # uniquement l'AEAD de haut niveau
    assert sys.modules.get("app.packets") is pk
