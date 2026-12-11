# US-062 (SCRUM-72) — Observer le réseau blockchain et vérifier une preuve depuis l'application

Story ajoutée au backlog : rendre la blockchain visible et vérifiable par chaque membre, sans croire l'interface sur parole.

## Livré
### Service blockchain
- `app/ledger/network.py` (`NetworkReader`, lecture seule) :
  - `GET /api/v1/chain/network` (`getChainNetwork`) : chain_id, consensus, hauteur, hash, heure et âge du dernier bloc, validateurs QBFT (`qbft_getValidatorsByBlockNumber`), pairs, prix du gaz, contrats du manifeste (adresse, bloc de déploiement, substitut), état de l'index local.
  - `GET /api/v1/chain/blocks?limit=n` (`listChainBlocks`, 1 ≤ n ≤ 20) : derniers blocs (numéro, hash, horodatage, nombre de transactions, proposeur).
- **Échec fermé** : nœud injoignable, autre chain_id, réponse incohérente → 503 `CHAIN_UNREACHABLE`, sans détail réseau. Seule valeur « inconnue » admise : `validators: null` si l'API QBFT n'est pas ouverte sur le nœud (jamais une liste inventée). Index illisible → signalé dégradé.
- Rôles : reader, contributor, org_admin (matrice régénérée, 61 opérations) ; relais existant de la passerelle `/api/v1/chain/*`.

### Web — page « Blockchain » (`#/blockchain`)
- Bandeau d'état (actif / arrêté / index dégradé), hauteur de bloc, validateurs, **tolérance aux pannes QBFT** (n ≥ 3f + 1), pairs, prix du gaz, index.
- Derniers blocs rafraîchis toutes les 4 s, validateurs avec le nombre de blocs proposés récemment, contrats déployés.
- **Vérificateur de preuve** : SHA-256 du paquet calculé dans le navigateur (`crypto.subtle`), comparé au `ciphertext_hash` lu on-chain ; verdict conforme / non conforme / retiré / introuvable, jamais positif par défaut. Le fichier n'est jamais envoyé.

## Tests
| Suite | Résultat |
|---|---|
| blockchain | 172 passed (14 nouveaux dans `tests/test_network.py` : valeurs relues, QBFT fermé, index illisible, nœud injoignable/incohérent/autre chaîne, bornes de `limit`, routes et 401) |
| gateway | 110 passed |
| web | 83/83 (6 nouveaux dans `tests/chain.test.mjs` : URL de preuve, SHA-256 de référence, verdicts, santé, tolérance), build OK |
| contrats | validate.py 108/108 |

Vérification visuelle avec des réponses factices (serveur Vite non versionné).

## Limites
- Tests unitaires avec nœud simulé ; à vérifier sur le réseau Besu local (`infra/besu`, `--rpc-http-api=ETH,NET,QBFT,WEB3` déjà ouvert).
- Le proposeur est lu dans le champ `miner` du bloc, que Besu QBFT renseigne avec l'adresse du proposeur.
