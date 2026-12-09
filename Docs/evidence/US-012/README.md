# Preuves US-012 — déployer les contrats du socle et publier leurs adresses

Ticket : SCRUM-22. Première livraison le 5 décembre 2026 (branche `SCRUM-22-us-012-deploiement`, déjà dans `develop`), avec un substitut de test à la place de `PublicationRegistry`. **Finalisation le 9 décembre 2026** (branche `SCRUM-22-us-012-registre-publications`, depuis `origin/develop` `a898ea4`) : le socle déploie le vrai `PublicationRegistry` (SCRUM-21 / US-011), sans réécriture d'US-011 ni d'US-007.

Environnement : Windows 11, Docker, réseau Besu QBFT neuf à 4 validateurs (`infra/besu/scripts/besu_network.py generate` puis `up`, projet Compose `ztc-besu`, distinct de la pile applicative `zerotrustchain-dev`, qui n'a pas été touchée). Clés de transaction de test générées par le provisionneur US-005 dans un répertoire temporaire hors du dépôt. Aucune clé, mot de passe ou chemin de secret dans ces preuves.

## Ce qui a changé le 9 décembre

- `contracts/deploy/core.json` (déjà aligné par SCRUM-21) : `OrganizationRegistry(gouvernance)`, puis `PublicationRegistry(@OrganizationRegistry)`, contrôle `organizationRegistry()`.
- [deploy_core.py](../../../tools/chain/deploy_core.py) : l'option `--allow-mock` est supprimée. Un contrat marqué `mock` dans `core.json` est refusé (code 2), sans compilation ni connexion. Un manifeste qui contient un substitut (ancien environnement de préparation) est incompatible pour `deploy` et `check` (code 3). `check` refuse aussi un manifeste « complete » auquel il manque un contrat du socle.
- Le substitut `PublicationRegistryDeployMock` et son test sont retirés du dépôt ; `Makefile`, exemples du contrat (`deployment-manifest.json`, contre-exemple) et scénario e2e pointent vers `src/PublicationRegistry.sol:PublicationRegistry`.
- Le champ `mock` du schéma du manifeste est conservé (contrat v1 inchangé) ; deploy-core l'écrit toujours à `false`.

## Critères

Légende : **réel** = démontré sur le réseau Besu QBFT avec les vrais contrats ; **simulé** = démontré sans nœud (tests unitaires) ; **bloqué** = dépend d'une story non livrée.

| Critère | Preuve | Statut |
|---|---|---|
| 1. Déploiement sur chaîne propre → manifeste utilisable | [e2e du 9 décembre](e2e-deploy-core-2026-12-09.json) : sur une chaîne neuve, manifeste `complete`, conforme au schéma, 2 transactions (`OrganizationRegistry`, `PublicationRegistry`) ; `check` relit le manifeste sans clé. Le même format de manifeste est lu par le service blockchain dans l'e2e US-013 (publication réelle). | **Réel** |
| 2. Les adresses contiennent le code attendu ; référence au registre des membres correcte | e2e : hash du code on-chain = manifeste ; code de `PublicationRegistry` = artefact compilé du dépôt (valeur immuable masquée) ; aucun contrat `mock` ; `organizationRegistry()` = adresse d'`OrganizationRegistry` ; `governance()` = compte D ; lecture fonctionnelle (`MAX_RECIPIENTS() = 32`, publication inconnue → version 0, statut Unknown) | **Réel** |
| 3. Chaîne ou manifeste incompatible → refus explicite | e2e : 11 refus, **0 transaction** : chain_id du manifeste, genesis différent, adresse sans le code attendu, autre build, manifeste avec clé privée, `check` sur une autre chaîne, nœud au mauvais chain_id, `core.json` déclarant un substitut, manifeste d'un ancien environnement avec substitut (`deploy` et `check`), ancienne option `--allow-mock`, clé du déployeur dans le dépôt. Tests sans nœud : 8 cas dans [tools/chain/tests](../../../tools/chain/tests/test_deploy_core.py). | **Réel** (+ simulé en complément) |
| 4. Réexécution documentée : reprend l'environnement compatible ou exige une action explicite | e2e : réexécution = 0 transaction, manifeste inchangé ; manifeste partiel repris (seul `PublicationRegistry` redéployé, 1 transaction) ; `--reset` archive l'ancien manifeste et crée un nouvel environnement. Documenté dans [tools/chain/README.md](../../../tools/chain/README.md). | **Réel** |

## Résultats

| Commande | Résultat |
|---|---|
| `python infra/besu/scripts/besu_network.py smoke-network` | 4 nœuds, chain_id 20261, transaction à prix nul confirmée |
| `node contracts/scripts/run.mjs test` | 51 tests réussis ; ABI publiées des deux registres inchangées |
| `python -m pytest -q tools/chain/tests libs/ztc_chain/tests` | 29 tests réussis (8 deploy-core + 21 ztc_chain) |
| `python scripts/e2e_deploy_core.py --secrets-dir <hors dépôt>` | **21/21** sur Besu ([rapport](e2e-deploy-core-2026-12-09.json)) |
| `python tools/contracts/validate.py` | 108/108 (schéma du manifeste, exemple et contre-exemple mis à jour) |
| Recherche des clés privées A, B et D dans les preuves | 0 occurrence |

Transparence : la toute première exécution, lancée environ 3 minutes après le démarrage du réseau, a donné 19/21. Le refus « genesis différent » était correct (code 3), mais le compteur de transactions du compte D a bougé de 2 pendant ce cas, et `--reset` s'est arrêté sur une erreur non gérée (code 1). Les deux exécutions suivantes, avec le même code et la même chaîne, ont donné 21/21. Cause probable, non démontrée : nœud `node-a` encore en rattrapage juste après le démarrage (lecture du nonce sur un bloc en retard, délai RPC dépassé).

L'ancien rapport du 5 décembre ([e2e-deploy-core-2026-12-05.json](e2e-deploy-core-2026-12-05.json)), produit avec le substitut, est conservé comme historique.

## Décisions

- Plus aucun substitut déployable, même pour un environnement de préparation : le vrai contrat existe.
- Un ancien manifeste produit avec le substitut n'est jamais réutilisé ; il faut `--reset`, qui l'archive.
- Le manifeste reste un contrat versionné (`deployment-manifest.schema.json`), lu par le service blockchain avec le même schéma.
- La compatibilité repose sur le chain_id **et** le hash du bloc genesis ; le code est vérifié contre l'artefact compilé et contre le hash enregistré.

## Reste à faire hors de ce ticket

- Relecture par un autre membre (définition de terminé).
- SCRUM-14 / US-007 : si le registre des membres change après sa relecture, l'ancien manifeste sera refusé (build différent) et il faudra `deploy --reset`.
