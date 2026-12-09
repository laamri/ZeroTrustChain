# Pipeline d'intégration continue

Le pipeline **ZeroTrustChain CI** vérifie les changements proposés avant leur intégration dans `develop`.

## Déclenchement

- ouverture ou mise à jour d'une Pull Request ciblant `develop` ;
- push direct sur `develop` ;
- lancement manuel depuis l'onglet **Actions** de GitHub.

Le workflow est défini dans `.github/workflows/ci.yml`. Il ne nécessite aucun secret GitHub : le job dispose uniquement de la permission `contents: read`.

## Contrôles exécutés

Le script `scripts/ci.py` orchestre les contrôles dans le même ordre en local et sur GitHub Actions :

1. tests unitaires du provisionnement des secrets (`tests/secrets`) ;
2. validation des schémas, exemples, contrats OpenAPI, vecteurs cryptographiques et scan de secrets (`tools/contracts/validate.py`) ;
3. tests du périmètre du scan de secrets : sources suivies, nouveaux fichiers, fichiers forcés dans Git et dépendances ignorées ;
4. tests du corpus synthétique et du chargement MISP (`tests/cti`), dont le refus des réponses de création non confirmées ;
5. tests de configuration Besu et MISP (`tests/infra`) : images figées, interfaces locales, volumes distincts et secrets obligatoires ;
6. installation Solidity depuis `contracts/package-lock.json`, compilation, 32 tests actuels et contrôle de l'ABI publiée ;
7. validation syntaxique de la configuration Docker Compose ;
8. construction des images des services CTI, Sharing, Blockchain, de la passerelle (gateway) et du frontend ;
9. exécution des tests pytest de chaque service dans son image Docker, dont ceux de la passerelle et de la bibliothèque partagée `libs/ztc_auth` (image de la passerelle) ;
10. tests du frontend (`npm test` : masquage des actions selon la matrice des rôles) ;
11. compilation de production du frontend avec Vite.

La validation des contrats (étape 2) vérifie aussi que `Docs/contracts/v1/role-matrix.v1.json` correspond exactement aux `x-roles` des contrats OpenAPI.

Le scan lit les fichiers suivis par Git et les nouveaux fichiers non ignorés. Un fichier ignoré ajouté avec `git add -f` reste contrôlé. Les dépendances installées, volumes et secrets locaux ignorés ne sont pas parcourus. Dans une archive sans Git, les dossiers générés connus sont exclus, tandis que les sources et fixtures sont vérifiées.

La compilation Solidity utilise `node contracts/scripts/run.mjs build` : elle ne réécrit pas l'ABI versionnée avant le test. Une ABI réellement périmée fait donc échouer le pipeline ; les différences de fins de ligne Windows/Linux ne changent pas le résultat. Ces tests utilisent une EVM locale et ne nécessitent pas de réseau Besu. GitHub Actions installe Node **24.15.0**.

Les services sont testés dans leurs conteneurs, avec les dépendances déclarées dans leurs fichiers `requirements-dev.txt`. Le frontend est construit dans son image Node 22 à partir du `package-lock.json`, via `npm ci`.

## Exécution locale

Prérequis : Python 3.12+, Node 24+ avec npm, Docker Desktop ou Docker Engine avec Docker Compose v2. Les tests MISP de configuration utilisent le client Compose sans démarrer MISP.

Depuis la racine du dépôt :

```bash
python -m pip install -r requirements-ci.txt
python scripts/ci.py
```

Sous Windows, les mêmes commandes fonctionnent dans PowerShell ou CMD si `python` et `docker` sont dans le PATH.

Le script s'arrête à la première étape en échec et retourne un code de sortie non nul. Il produit :

- `reports/ci-summary.md` : synthèse des étapes ;
- `reports/contracts-validation.md` : détails de la validation des contrats.

## Résultat GitHub Actions

Le job doit être vert pour que les contrôles automatisés passent. Les rapports sont publiés comme artefact `zerotrustchain-ci-reports` (conservation de 14 jours).

Un pipeline vert signifie que les contrôles automatisés définis ici ont réussi ; il ne remplace ni la revue de code, ni les tests fonctionnels manuels, ni une analyse de sécurité exhaustive.

La [validation du 5 décembre 2026](evidence/US-017/validation-2026-12-05.json) conserve le résultat local **18/18 étapes**, les tests et les contrôles négatifs : une ABI modifiée ou invalide est refusée, ainsi qu'un secret synthétique dans une nouvelle source ou un fichier ignoré ajouté de force. Le workflow GitHub mis à jour sera exécuté lors du push ou de la PR.
