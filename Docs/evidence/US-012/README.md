# Preuves US-012 — déployer les contrats du socle et publier leurs adresses

Date : **5 décembre 2026**. Ticket : SCRUM-22. Branche : `SCRUM-22-us-012-deploiement`, créée depuis `SCRUM-16-us-009-roles` (`879c8f7`).

**Statut : préparation, non terminée.** Ne pas marquer le ticket comme terminé :

- `OrganizationRegistry` (SCRUM-14 / US-007) est utilisé tel quel, sans réécriture. Il est fusionné dans `develop`, mais SCRUM-14 est toujours « Revue en cours » dans Jira.
- `PublicationRegistry` (SCRUM-21 / US-011) n'est pas livré. Son contrat n'a pas été inventé : un substitut **de test**, [`PublicationRegistryDeployMock`](../../../contracts/src/test/PublicationRegistryDeployMock.sol), sert uniquement à vérifier l'ordre de déploiement, le manifeste et la référence au registre des membres.
- La relecture par un autre membre reste à faire.

Environnement : Windows 11, Docker, réseau Besu QBFT à 4 validateurs démarré par `infra/besu/scripts/besu_network.py up` (projet Compose `ztc-besu`, distinct de la pile applicative). Clés de transaction générées par le provisionneur US-005 dans un répertoire temporaire hors du dépôt. Aucune clé, mot de passe ou chemin de secret dans ces preuves.

## Critères

Légende : **réel** = démontré sur le réseau Besu QBFT avec les vrais contrats ; **simulé** = démontré avec un substitut de test ou une chaîne simulée ; **bloqué** = dépend d'une story non livrée.

| Critère | Preuve | Statut |
|---|---|---|
| 1. Déploiement sur chaîne propre → manifeste utilisable par les services | [e2e](e2e-deploy-core-2026-12-05.json) : manifeste `complete`, conforme au schéma du contrat, 2 transactions ; `check` relit le manifeste sans clé. Schéma, exemple et contre-exemple validés par `validate.py`. | **Réel** pour OrganizationRegistry ; **simulé** pour PublicationRegistry (substitut) |
| 2. Les adresses contiennent le code attendu ; référence au registre des membres correcte | e2e : hash du code on-chain = manifeste, code = artefact compilé (valeurs immuables masquées), `governance()` = compte D (US-005), `organizationRegistry()` du substitut = adresse du registre | **Réel** pour le code et la gouvernance ; **simulé** pour la référence (fonction supposée du futur contrat US-011) |
| 3. Chaîne ou manifeste incompatible → refus explicite | e2e : 9 refus sans aucune transaction (chain_id du manifeste, genesis différent, adresse sans le code attendu, autre build, manifeste avec clé privée, `check` sur une autre chaîne, nœud au mauvais chain_id, substitut sans `--allow-mock`, clé dans le dépôt) ; 21 tests `libs/ztc_chain` | **Réel** |
| 4. Réexécution documentée : reprise compatible ou action explicite pour réinitialiser | e2e : réexécution = 0 transaction et manifeste inchangé ; manifeste partiel repris (1 seule transaction, registre conservé) ; `--reset` archive l'ancien manifeste et crée un nouvel environnement. Documenté dans [tools/chain/README.md](../../../tools/chain/README.md). | **Réel** |

Livrables : script [deploy-core](../../../tools/chain/deploy_core.py), manifeste sans secret (exemple réel sans ABI dans le rapport, champ `manifest_example`), smoke test de lecture (`deploy_core.py check`).

## Résultats

| Commande | Résultat |
|---|---|
| `python infra/besu/scripts/besu_network.py smoke-network` | 4 nœuds, chain_id 20261, 3 pairs chacun, transaction à prix nul confirmée |
| `npm --prefix contracts test` | 32 tests réussis (30 existants + 2 pour le substitut) ; ABI publiée inchangée |
| `python -m pytest -q libs/ztc_chain/tests` | 21 tests réussis (chaîne simulée) |
| `python scripts/e2e_deploy_core.py --secrets-dir <hors dépôt>` | 17/17 sur Besu ([rapport](e2e-deploy-core-2026-12-05.json)) |
| `python tools/contracts/validate.py` | 102/102 contrôles (schéma du manifeste, exemple, contre-exemple) |
| Recherche des clés privées A, B et D (hex et PEM) dans le rapport | 0 occurrence |

## Décisions

- Le manifeste est un contrat versionné (`deployment-manifest.schema.json`) : le service blockchain le valide avec le même schéma.
- La compatibilité repose sur le chain_id **et** le hash du bloc genesis : une chaîne réinitialisée avec le même chain_id est refusée.
- Le code est vérifié deux fois : contre l'artefact compilé (deploy-core) et contre le hash enregistré (deploy-core et service).
- La compilation est forcée en un seul build, identifié par son `build_id` déterministe : un build mélangé est refusé.
- Aucun déploiement silencieux d'un nouvel environnement : seul `--reset` le permet, et l'ancien manifeste est archivé.
- Les manifestes locaux (`deployments/`) sont ignorés par Git : les adresses dépendent de chaque chaîne locale.
- Actualisation de la revue Sprint 1 : la compilation et les tests Solidity sont maintenant dans `scripts/ci.py`, avec Node 24 et une EVM locale. Le scénario Besu reste une recette séparée. Les tests de `libs/ztc_chain` sont exécutés avec ceux du service blockchain (US-013).

## À faire quand les prérequis seront livrés

- **US-011 (SCRUM-21)** : remplacer le substitut dans `contracts/deploy/core.json`, aligner le constructeur et la lecture de la référence au registre, relancer `deploy --reset`, puis rejouer `e2e_deploy_core.py`.
- **US-007 (SCRUM-14)** : après la relecture, relancer le déploiement si le registre change ; l'ancien manifeste sera refusé (build différent).
