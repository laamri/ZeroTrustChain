# Service blockchain

Santé (US-002) et soumission de transactions signées localement vers le registre (US-013, en préparation : voir [preuves US-013](../../Docs/evidence/US-013/README.md)).

| | |
|---|---|
| Port | 8003 |
| Santé | `GET /internal/chain/health` |
| Transactions | `POST /internal/chain/transactions` (en-tête `Idempotency-Key` UUID v4, 202 + `TxTask`) et `GET /internal/chain/transactions/{operation_id}` — [contrat](../../Docs/contracts/v1/openapi/blockchain.openapi.yaml) |
| Préfixes réservés | `/api/v1/chain`, `/internal/chain` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` et `ORG_ID` obligatoires ; `GATEWAY_PUBLIC_KEY_FILE` ; adaptateur facultatif `CHAIN_RPC_URL`, `CHAIN_MANIFEST_FILE`, `CHAIN_ID`, `TX_KEY_FILE`, `GOVERNANCE_KEY_FILE`, `ALLOWED_CALLERS`, `CALLER_PUBLIC_KEY_DIR` |
| Contrôle d'accès | [libs/ztc_auth](../../libs/ztc_auth/README.md) : utilisateurs via la passerelle (US-009) ; routes `service:*` via jetons d'appelant Ed25519 (US-013), refus par défaut |

## Adaptateur de registre (US-013)

[app/ledger](app/ledger) : [adapter.py](app/ledger/adapter.py) (cycle), [keys.py](app/ledger/keys.py) (signature locale), [store.py](app/ledger/store.py) (suivi SQLite), [commands.py](app/ledger/commands.py) (commandes du contrat).

1. **Avant tout envoi** : commande conforme au contrat (champs inconnus refusés) ; appelant habilité pour l'action (`service:admin` pour `register_org` / `suspend_org` / `reactivate_org`, `service:sharing` pour les publications) ; clé du compte présente ; manifeste US-012 conforme et compatible avec la chaîne (chain_id, genesis, code déployé, via [ztc_chain](../../libs/ztc_chain/README.md)) ; `eth_chainId` du nœud = `CHAIN_ID` ; compte de gouvernance = `governance()` du registre.
2. **Envoi**, sous le verrou du compte : simulation (`estimateGas`), nonce = max(nonce `pending` du nœud, suivi local), signature **locale** (`eth_account`), `eth_sendRawTransaction`. Le nœud ne détient aucune clé.
3. **Suivi** : `submitted` tant qu'aucun reçu ; `confirmed` seulement sur reçu de statut 1 (`confirmed_at` = horodatage du bloc) ; `reverted` sur statut 0 ; `failed` si rien n'a été envoyé (revert à la simulation, nœud injoignable) ou si l'envoi est incertain (l'état est alors relu sur la chaîne par le hash calculé localement). Un fil de suivi relit les reçus toutes les 2 s.
4. **Raisons assainies** (≤ 200 caractères) : nom de l'erreur du contrat lu dans l'ABI du manifeste, sinon libellé générique ; jamais le message brut du nœud, l'URL RPC ou des données signées.
5. **Clés** : uniquement des chemins dans l'environnement ; fichier refusé s'il est lisible par le groupe ou les autres (POSIX) ; une clé configurée mais absente ou invalide empêche le démarrage ; ni représentation textuelle, ni sérialisation, ni journalisation de la clé.

Commandes de publication (vrai PublicationRegistry, SCRUM-21 / US-011), signées par le compte de publication de l'organisation (`TX_KEY_FILE`) :

- `publish` : version 1 → `publishV1` (`previous_version` absente) ; version n > 1 → `publishNextVersion` avec `previous_version = n - 1`. Toute autre combinaison est refusée en 422 avant envoi. Le contrat vérifie l'éditeur actif, l'auteur, les destinataires actifs et l'unicité de l'empreinte (refus à la simulation → `failed`, rien n'est envoyé) ;
- `withdraw` → `withdrawPublication` : le registre retire la publication entière, donc `version` doit être la dernière version enregistrée (409 `CONFLICT` sinon) ;
- `update_recipients` → `updateRecipients(publication_id, version, recipients)` (US-040) : signé par le compte de publication, réservé à `service:sharing` ; le contrat contrôle l'auteur, le statut et les destinataires. Les enveloppes sont préparées et persistées par sharing avant soumission ; le reçu est suivi comme pour une publication ;
- `assess` : **non disponible**, US-011 n'a aucune fonction d'évaluation ; refus 503 `CHAIN_UNREACHABLE` avant tout envoi ;
- un manifeste où `PublicationRegistry` est absent ou marqué `mock` (ancien environnement de préparation) est refusé (503).

**OrganizationRegistry** (SCRUM-14 / US-007) et **PublicationRegistry** (SCRUM-21 / US-011) sont utilisés tels que fusionnés, sans modification. Preuves : [US-013](../../Docs/evidence/US-013/README.md).

## Tests

Sans Docker (depuis ce répertoire) :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt -r ../../libs/ztc_chain/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth;../../libs/ztc_chain;."
$env:ZTC_ROLE_MATRIX_FILE = "../../Docs/contracts/v1/role-matrix.v1.json"
python -m pytest -q
```

Dans l'image (projet Compose séparé, sans toucher aux conteneurs en cours) :

```powershell
docker compose -p ztc-scrum23-test build blockchain-org-a
```

```powershell
docker compose -p ztc-scrum23-test run --rm --no-deps --entrypoint python blockchain-org-a -m pytest -q -p no:cacheprovider
```

Bout en bout sur Besu (réseau `infra/besu` démarré, secrets US-005 de A et D hors dépôt) :

```powershell
python scripts/e2e_ledger.py --secrets-dir <hors dépôt> --report Docs/evidence/US-013/e2e-ledger.json
```
