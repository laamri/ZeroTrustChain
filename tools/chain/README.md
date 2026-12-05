# deploy-core — déploiement des contrats du socle (SCRUM-22 / US-012)

**Statut : préparation, non terminée.** `OrganizationRegistry` (SCRUM-14 / US-007) est fusionné mais toujours en revue dans Jira. `PublicationRegistry` (SCRUM-21 / US-011) n'est pas livré : il est remplacé par un **substitut de test** clairement marqué, [`PublicationRegistryDeployMock`](../../contracts/src/test/PublicationRegistryDeployMock.sol), qui ne contient aucune logique de publication.

## Ce que fait la commande

1. Compile tous les contrats en un seul build (`node contracts/scripts/run.mjs compile --force`). Le compilateur est fixé par `contracts/hardhat.config.ts` : solc 0.8.39 (paquet npm verrouillé), cible `london`, optimiseur 200. deploy-core refuse un build compilé avec d'autres réglages que ceux de [`contracts/deploy/core.json`](../../contracts/deploy/core.json).
2. Vérifie que le nœud annonce le chain_id attendu (20261 par défaut).
3. Déploie dans l'ordre de `core.json` : `OrganizationRegistry(gouvernance)`, puis `PublicationRegistry(adresse du registre)`. Chaque transaction est signée localement par la clé du déployeur.
4. Contrôle chaque adresse : le code présent est celui de l'artefact compilé (valeurs immuables exceptées), puis lit les références (`governance()`, `organizationRegistry()`).
5. Écrit le manifeste ([schéma](../../Docs/contracts/v1/schemas/deployment-manifest.schema.json)) : chain_id, hash du bloc genesis, adresses, ABI, hash du code déployé, version du code (build_id, commit git, hash de `core.json`, réglages du compilateur). Le manifeste est réécrit après chaque contrat : un déploiement interrompu reste « partial ».

## Commandes

Depuis la racine du dépôt, réseau Besu démarré (`python infra/besu/scripts/besu_network.py up`) :

```powershell
python -m pip install -r tools/chain/requirements.txt
```

```powershell
npm --prefix contracts ci --no-audit --no-fund
```

```powershell
python tools/chain/deploy_core.py deploy --deployer-key-file $env:ZTC_SECRETS_DIR\D\private\transaction_private.hex --allow-mock
```

```powershell
python tools/chain/deploy_core.py check
```

`check` est le smoke test de lecture : il ne demande aucune clé et n'envoie aucune transaction.

| Option | Effet |
|---|---|
| `--deployer-key-file` | Clé de transaction du coordinateur D (US-005). Le fichier doit être **hors du dépôt**. La clé n'est jamais affichée ni écrite. |
| `--governance` | Adresse de gouvernance du registre (défaut : adresse du déployeur). |
| `--allow-mock` | Obligatoire tant que `core.json` contient un substitut de test. Sans elle, refus avant toute transaction. |
| `--reset` | Archive le manifeste existant (`*.replaced.json`) et déploie un nouvel environnement. |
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
| `--reset` | Seule façon de créer un autre environnement quand un manifeste existe. |

Codes de sortie : 0 succès, 2 configuration (dont substitut sans `--allow-mock`, clé dans le dépôt), 3 incompatibilité, 4 transaction échouée, 5 nœud injoignable.

## Tests

```powershell
python -m pytest -q libs/ztc_chain/tests
```

```powershell
python scripts/e2e_deploy_core.py --secrets-dir $env:ZTC_SECRETS_DIR --report Docs/evidence/US-012/e2e-deploy-core.json
```

Les tests de `libs/ztc_chain` utilisent une chaîne simulée. Le scénario `e2e_deploy_core.py` lance la vraie commande contre le réseau Besu QBFT : [preuves US-012](../../Docs/evidence/US-012/README.md).

## À faire quand US-011 sera livré

Remplacer dans `core.json` l'artefact `PublicationRegistryDeployMock` par le vrai contrat, retirer `mock`, aligner les arguments du constructeur et la fonction de contrôle de la référence (`organizationRegistry()` est une hypothèse), puis relancer avec `--reset` : le changement de `core.json` et du build rend l'ancien manifeste incompatible.
