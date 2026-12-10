# deploy-core — déploiement des contrats du socle (SCRUM-22 / US-012)

**Contrats intégrés :** `OrganizationRegistry` (US-007), puis le vrai `PublicationRegistry` (US-011). Les deux contrats sont compilés avec solc 0.8.39, cible London et optimiseur 200, conformément à `contracts/hardhat.config.ts` et à la configuration QBFT de Besu.

## Ce que fait la commande

1. Compile tous les contrats en un seul build (`node contracts/scripts/run.mjs compile --force`). Les ABI versionnées sont exportées par contrat.
2. Vérifie que le nœud annonce le chain_id attendu (20261 par défaut).
3. Déploie dans l'ordre de `core.json` : `OrganizationRegistry(gouvernance)`, puis `PublicationRegistry(adresse du registre)`. Chaque transaction est signée localement par la clé du déployeur.
4. Contrôle chaque adresse : le code présent est celui de l'artefact compilé (valeurs immuables exceptées), puis lit les références (`governance()`, `organizationRegistry()`).
5. Écrit le manifeste : chain_id, hash du bloc genesis, adresses, ABI, hash du code déployé, version du code (build_id, commit git, hash de `core.json`, réglages du compilateur). Le manifeste est réécrit après chaque contrat : un déploiement interrompu reste « partial ».

## Commandes

Depuis la racine du dépôt, réseau Besu démarré (`python infra/besu/scripts/besu_network.py up`) :

```powershell
python -m pip install -r tools/chain/requirements.txt
```

```powershell
npm --prefix contracts ci --no-audit --no-fund
```

```powershell
python tools/chain/deploy_core.py deploy --deployer-key-file $env:ZTC_SECRETS_DIR\D\private\transaction_private.hex
```

```powershell
python tools/chain/deploy_core.py check
```

`check` est le smoke test de lecture : il ne demande aucune clé et n'envoie aucune transaction.

| Option | Effet |
|---|---|
| `--deployer-key-file` | Clé de transaction du coordinateur D (US-005), hors du dépôt. La clé n'est jamais affichée ni écrite. |
| `--governance` | Adresse de gouvernance du registre (défaut : adresse du déployeur). |
| `--reset` | Archive le manifeste existant et déploie un nouvel environnement. |
| `--manifest` | Défaut : `deployments/<environnement>/core-manifest.json` (ignoré par Git : les adresses dépendent de la chaîne locale). |
| `--expected-chain-id` | Défaut 20261. |
| `--skip-compile` | Réutilise les artefacts déjà compilés (ils doivent former un seul build). |

## Réexécution

| Situation | Résultat |
|---|---|
| Manifeste absent | Déploiement complet. |
| Manifeste compatible et complet | Réutilisé, **aucune transaction**, lectures de contrôle. |
| Manifeste compatible et partiel | Reprise : seuls les contrats manquants sont déployés. |
| Chain_id ou genesis différent, code absent ou différent aux adresses, autre build, `core.json` modifié, autre gouvernance, manifeste non conforme | **Refus explicite**, code 3, aucune transaction. |
| Manifeste d'un ancien environnement contenant le substitut de test | **Refus explicite**, code 3 (`deploy` et `check`) : `--reset` l'archive. |
| `--reset` | Seule façon de créer un autre environnement quand un manifeste existe. |

Codes de sortie : 0 succès, 2 configuration, 3 incompatibilité, 4 transaction échouée, 5 nœud injoignable.

## Tests

```powershell
python -m pytest -q tools/chain/tests libs/ztc_chain/tests
```

```powershell
python scripts/e2e_deploy_core.py --secrets-dir $env:ZTC_SECRETS_DIR --report Docs/evidence/US-012/e2e-deploy-core.json
```

Les tests de `tools/chain/tests` (refus sans nœud : substitut de test, ancien manifeste, option `--allow-mock` supprimée) et de `libs/ztc_chain` utilisent une chaîne simulée. Le scénario `e2e_deploy_core.py` lance la vraie commande contre le réseau Besu QBFT. Le manifeste d'un ancien déploiement avec le substitut mock est incompatible avec le nouveau build et `core.json` ; utiliser `--reset` uniquement si l'on décide explicitement de remplacer cet environnement local.
