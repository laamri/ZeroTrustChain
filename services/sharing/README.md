# Service sharing

Squelette US-002 et premières briques internes du partage, sans route métier : paquet chiffré CTI1 (US-022).

| | |
|---|---|
| Port | 8002 |
| Santé | `GET /internal/sharing/health` |
| Préfixes réservés | `/api/v1/sharing`, `/exchange/v1`, `/internal/sharing` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` (`org-a`, `org-b`…) et `ORG_ID` obligatoires ; `GATEWAY_PUBLIC_KEY_FILE` (clé publique de la passerelle) |
| Contrôle d'accès | [libs/ztc_auth](../../libs/ztc_auth/README.md) : jeton de service de la passerelle de l'organisation, rôles de la [matrice](../../Docs/contracts/v1/role-matrix.md), refus par défaut (US-009) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```

## Paquet chiffré CTI1 (US-022)

[app/packets.py](app/packets.py) implémente [packet-format.md](../../Docs/contracts/v1/crypto/packet-format.md) (ADR-001, D5) **sans réseau ni disque** :

| Étape | Détail |
|---|---|
| Entrée | objet `plaintext` validé par [plaintext.schema.json](../../Docs/contracts/v1/schemas/plaintext.schema.json), contexte (`publication_id`, `version`, `producer_org_id`) identique au clair |
| Sérialisation | JSON canonique JCS restreint (aucun flottant, clés textuelles) |
| Chiffrement | AES-256-GCM (`cryptography`), clé de 32 octets et nonce de 12 octets tirés de `os.urandom` à chaque préparation ; AAD `CTI-SHARE/v1\|pkg\|publication\|version\|producteur` |
| Fichier | `CTI1 \|\| nonce \|\| chiffré \|\| tag`, 10 Mio au plus |
| Empreinte | `0x` + SHA-256 de tous les octets du fichier |
| Clé | rendue en mémoire seulement (`ContentKey` : ni texte, ni pickle, ni copie) ; enveloppes RSA : US-023 |

`open_packet` applique l'ordre du contrat : empreinte (`HASH_MISMATCH`), format et version (`FORMAT_INVALID`, `PAYLOAD_TOO_LARGE`), déchiffrement (`DECRYPT_FAILED`), clair canonique et conforme, contexte du clair = contexte authentifié (`FORMAT_INVALID`). Un générateur d'aléa qui resservirait une clé ou un nonce dans le processus est refusé.

Tests : [tests/test_packets.py](tests/test_packets.py), avec fixtures croisées sur le [vecteur du contrat](../../Docs/contracts/v1/crypto/vectors/packet-v1.json) (octets identiques à la référence `tools/contracts/ctishare_crypto.py`). Preuves : [US-022](../../Docs/evidence/US-022/README.md).

