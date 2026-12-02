"""Génère les vecteurs de test CTI-SHARE/v1 et les clés de TEST associées.

    python tools/contracts/gen_vectors.py            # ne réécrit rien si les vecteurs existent
    python tools/contracts/gen_vectors.py --force    # régénère (les enveloppes RSA changent)

Les clés produites sont des FIXTURES publiques, préfixées TEST-ONLY, à ne jamais
utiliser hors des tests. Elles sont exclues du scan de secrets par leur chemin.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import ctishare_crypto as cc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
V = ROOT / "Docs/contracts/v1/crypto/vectors"
KEYS = V / "test-keys"


def fixed_id(label: str) -> str:
    """Identifiants stables pour les fixtures (en production : 32 octets CSPRNG)."""
    return "0x" + hashlib.sha256(f"cti-share-fixture:{label}".encode()).hexdigest()


ORG = {k: fixed_id(f"org-{k}") for k in "ABC"}
PUB_ID = fixed_id("publication-P-001")
CHAIN_ID = 1337

PLAINTEXT = {
    "schema": "cti-share/plaintext/v1",
    "publication_id": PUB_ID,
    "version": 1,
    "producer_org_id": ORG["A"],
    "content": {
        "profile": "cti-share/filtered-event/v1",
        "source_event_uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11",
        "restrictions": {"tlp": "amber", "misp_distribution": "4"},
        "attack_techniques": ["T1566.002"],
        "Event": {
            "uuid": "5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11",
            "info": "Campagne de phishing synthétique (fixture)",
            "date": "2026-11-20",
            "threat_level_id": "2",
            "analysis": "1",
            "Tag": [{"name": "tlp:amber"}, {"name": "misp-galaxy:mitre-attack-pattern=\"Spearphishing Link - T1566.002\""}],
            "Attribute": [
                {"uuid": "8b0e7a64-1c2d-4e5f-9a8b-7c6d5e4f3a21", "type": "domain", "category": "Network activity",
                 "value": "login-portal.example.com", "to_ids": True},
                {"uuid": "c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e6f", "type": "ip-dst", "category": "Network activity",
                 "value": "203.0.113.42", "to_ids": True, "comment": "TEST-NET-3, adresse documentaire"},
            ],
        },
    },
}


def write_pem_private(path, key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def pub_pem(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if (V / "packet-v1.json").exists() and not args.force:
        print("vecteurs déjà présents (utiliser --force pour régénérer)")
        return 0
    KEYS.mkdir(parents=True, exist_ok=True)

    # --- clés de test : RSA 3072 (chiffrement) et Ed25519 depuis graine fixe (signature)
    rsa_keys = {}
    for org in "ABC":
        k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        write_pem_private(KEYS / f"TEST-ONLY-org-{org}-enc-rsa3072.pem", k)
        (KEYS / f"org-{org}-enc-rsa3072.pub.pem").write_text(pub_pem(k), encoding="utf-8")
        rsa_keys[org] = k
    ed_seed = {org: hashlib.sha256(f"cti-share-fixture:ed25519:{org}".encode()).digest() for org in "ABC"}
    ed_keys = {org: Ed25519PrivateKey.from_private_bytes(s) for org, s in ed_seed.items()}

    # --- paquet
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    nonce = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab")
    pt = cc.canonical_json(PLAINTEXT)
    aad = cc.package_aad(PUB_ID, 1, ORG["A"])
    blob = cc.seal_package(pt, key, nonce, aad)
    envelopes = []
    for org, kid in (("A", "org-a-enc-2026-01"), ("B", "org-b-enc-2026-01")):
        label = cc.envelope_label(PUB_ID, 1, ORG[org])
        envelopes.append({"org_id": ORG[org], "kid": kid, "alg": "RSA-OAEP-256",
                          "oaep_label": label.decode(),
                          "wrapped_key": cc.b64u(cc.wrap_key(rsa_keys[org].public_key(), key, label))})
    tampered = bytearray(blob)
    tampered[40] ^= 0x01

    packet = {
        "description": "Vecteur CTI1 : A publie P-001 v1 pour B. AES-256-GCM, clé et nonce FIXES (test uniquement : en production, clé et nonce aléatoires par paquet).",
        "inputs": {"publication_id": PUB_ID, "version": 1, "producer_org_id": ORG["A"],
                   "recipients": [ORG["B"]], "aes_key_hex": key.hex(), "nonce_hex": nonce.hex(),
                   "plaintext_object": PLAINTEXT},
        "derived": {"plaintext_jcs_utf8_sha256": cc.sha256_hex(pt), "plaintext_len": len(pt),
                    "aad": aad.decode(), "file_b64": cc.b64u(blob), "file_len": len(blob),
                    "ciphertext_sha256": cc.package_ciphertext_hash(blob)},
        "envelopes": envelopes,
        "negative_cases": [
            {"id": "NEG-PKT-01", "what": "1 octet du fichier modifié (offset 40)", "file_b64": cc.b64u(bytes(tampered)),
             "expect": ["HASH_MISMATCH avant déchiffrement", "InvalidTag si déchiffré malgré tout"]},
            {"id": "NEG-PKT-02", "what": "Fichier valide, AAD reconstruite avec version=2",
             "aad": cc.package_aad(PUB_ID, 2, ORG["A"]).decode(), "expect": ["InvalidTag → DECRYPT_FAILED"]},
            {"id": "NEG-PKT-03", "what": "Enveloppe de B déballée avec le label de C",
             "oaep_label": cc.envelope_label(PUB_ID, 1, ORG["C"]).decode(), "expect": ["échec OAEP → DECRYPT_FAILED"]},
            {"id": "NEG-PKT-04", "what": "C demande sa clé : aucune enveloppe pour C", "org_id": ORG["C"],
             "expect": ["ACCESS_DENIED côté API, aucune enveloppe servie"]},
        ],
        "test_keys": {o: {"private_pem": f"test-keys/TEST-ONLY-org-{o}-enc-rsa3072.pem",
                          "public_pem": f"test-keys/org-{o}-enc-rsa3072.pub.pem",
                          "fingerprint_sha256": cc.public_key_fingerprint(rsa_keys[o].public_key())} for o in "ABC"},
    }

    # --- signature de requête : B demande le paquet à A
    req = dict(chain_id=CHAIN_ID, org_id=ORG["B"], kid="org-b-sig-2026-01", recipient_org_id=ORG["A"],
               method="GET", target=f"/exchange/v1/publications/{PUB_ID}/versions/1/package",
               body=b"", date="2026-12-02T15:00:00Z", nonce=cc.b64u(bytes(range(16))))
    sig = cc.sign_request(ed_keys["B"], **req)
    sstring = cc.signing_string(**req).decode()

    def mutate(**chg):
        r = dict(req); r.update(chg); return r

    signing = {
        "description": "Vecteur de signature Ed25519 (déterministe). Graines FIXES de test uniquement.",
        "keys": {o: {"kid": f"org-{o.lower()}-sig-2026-01", "seed_hex_TEST_ONLY": ed_seed[o].hex(),
                     "public_key": cc.b64u(ed_keys[o].public_key().public_bytes(serialization.Encoding.Raw,
                                                                               serialization.PublicFormat.Raw))}
                 for o in "ABC"},
        "request": {k: (v.decode() if isinstance(v, bytes) else v) for k, v in req.items()},
        "signing_string": sstring,
        "headers": {"CTI-Share-Org": ORG["B"], "CTI-Share-Kid": req["kid"], "CTI-Share-Date": req["date"],
                    "CTI-Share-Nonce": req["nonce"], "CTI-Share-Content-SHA256": cc.sha256_hex(b""),
                    "CTI-Share-Signature": sig},
        "negative_cases": [
            {"id": "NEG-SIG-01", "what": "cible modifiée (version 2)", "change": {"target": req["target"].replace("/versions/1/", "/versions/2/")}, "expect": "SIGNATURE_INVALID"},
            {"id": "NEG-SIG-02", "what": "destinataire modifié (C)", "change": {"recipient_org_id": ORG["C"]}, "expect": "SIGNATURE_INVALID"},
            {"id": "NEG-SIG-03", "what": "chain_id d'un autre réseau", "change": {"chain_id": 2018}, "expect": "SIGNATURE_INVALID"},
            {"id": "NEG-SIG-04", "what": "signature par la clé de C en se présentant comme B", "signer": "C", "expect": "SIGNATURE_INVALID"},
            {"id": "NEG-SIG-05", "what": "requête rejouée avec le même nonce", "expect": "REPLAY_DETECTED (comportemental)"},
            {"id": "NEG-SIG-06", "what": "date décalée de +10 min", "change": {"date": "2026-12-02T15:10:00Z"}, "now": "2026-12-02T15:00:00Z", "expect": "CLOCK_SKEW (comportemental)"},
        ],
    }
    (V / "packet-v1.json").write_text(json.dumps(packet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (V / "request-signing-v1.json").write_text(json.dumps(signing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (V / "fixture-ids.json").write_text(json.dumps({"chain_id": CHAIN_ID, "orgs": ORG, "publication_P001": PUB_ID}, indent=2) + "\n", encoding="utf-8")
    print("vecteurs générés dans", V.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
