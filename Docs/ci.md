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
3. validation syntaxique de la configuration Docker Compose ;
4. construction des images des services CTI, Sharing, Blockchain, de la passerelle (gateway) et du frontend ;
5. exécution des tests pytest de chaque service dans son image Docker, dont ceux de la passerelle et de la bibliothèque partagée `libs/ztc_auth` (image de la passerelle) ;
6. tests du frontend (`npm test` : masquage des actions selon la matrice des rôles) ;
7. compilation de production du frontend avec Vite.

La validation des contrats (étape 2) vérifie aussi que `Docs/contracts/v1/role-matrix.v1.json` correspond exactement aux `x-roles` des contrats OpenAPI.

Les services sont testés dans leurs conteneurs, avec les dépendances déclarées dans leurs fichiers `requirements-dev.txt`. Le frontend est construit dans son image Node 22 à partir du `package-lock.json`, via `npm ci`.

## Exécution locale

Prérequis : Python 3.12+, Docker Desktop ou Docker Engine avec Docker Compose v2.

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
