# Registres Solidity ZeroTrustChain

Tickets : **SCRUM-14 / US-007** (`OrganizationRegistry`) et **SCRUM-21 / US-011** (`PublicationRegistry`). Les deux contrats, leurs interfaces, ABI et tests sont versionnés ici.

La relecture indépendante prévue par les définitions de terminé reste à enregistrer dans Jira. ADR-001 est encore indiqué « Proposé » dans son en-tête ; le contrat US-011 suit le schéma publication v1 existant sans introduire de décision cryptographique nouvelle. Une preuve antérieure du déploiement d'`OrganizationRegistry` sur Besu est archivée dans [US-012](../Docs/evidence/US-012/README.md) ; le déploiement du socle décrit ci-dessous utilise désormais le vrai `PublicationRegistry`, et non le substitut de test.

## Suivre les étapes

Prérequis : **Node.js 24 ou plus récent**, npm. Version testée dans le dépôt : Node.js 24.15.0. Docker et MISP ne sont pas nécessaires aux tests locaux.

### 1 Installer les dépendances

```powershell
npm --prefix contracts ci --no-audit --no-fund
```

`package-lock.json` fixe les versions, dont Hardhat 3.24.0, Solidity 0.8.39 et ethers 6.17.0. Le compilateur est fourni par le package `solc` verrouillé ; Hardhat utilise son chemin local sans téléchargement séparé du compilateur.

### 2 Compiler et exporter les ABI

```powershell
npm --prefix contracts run compile
```

Le compilateur est fixé par `contracts/hardhat.config.ts` : solc 0.8.39, cible London, optimiseur 200. Les résultats de build restent dans `artifacts/`, ignoré par Git. La commande exporte `abi/OrganizationRegistry.json` et `abi/PublicationRegistry.json`. La compilation et la chaîne de test ciblent **London**, conformément au genesis versionné de [Besu](../infra/besu/config/qbft-config.json).

### 3 Exécuter les tests

```powershell
npm --prefix contracts test
```

Les tests vérifient les accès, les doublons, les transitions et les événements des deux registres, ainsi que les invariants de publication et la correspondance des ABI versionnées avec les contrats compilés.

Le pipeline compile avec `node contracts/scripts/run.mjs build`, puis vérifie les ABI versionnées sans les réexporter avant le contrôle. Les différences de format JSON et de fins de ligne n'entraînent pas de faux échec.

### Recette adverse des registres (US-052)

```powershell
npm --prefix contracts run test:invariants
```

La suite utilise les quatre contrats réels et des comptes A/B/C/D distincts des membres de gouvernance.
Elle compare l'état observable avant/après chaque transaction revertée et vérifie toutes les preuves
antérieures dans quatre séquences de 48 étapes à graines fixes. Elle est aussi incluse dans `npm --prefix contracts test`
et dans la CI existante. [Couverture, résultat, analyse et limites](../Docs/evidence/US-052/README.md).

Analyse statique optionnelle en local, exécutée par un job CI dédié (environnement Python séparé) :

```powershell
python -m venv contracts/.venv
contracts/.venv/Scripts/python.exe -m pip install -r contracts/requirements-analysis.txt
contracts/.venv/Scripts/python.exe contracts/scripts/analyze.py --output reports/us052-static-analysis.json
```

Sous Linux, utiliser `contracts/.venv/bin/python`. L'export utilise le compilateur `solc` verrouillé par npm,
les sources de production courantes et les réglages London/200. Les alertes sont conservées pour analyse ;
une erreur d'outil ou de compilation fait échouer la commande. Un job réussi ne signifie pas « aucune vulnérabilité ».
Le défaut d'initialisation [SCRUM-75](https://zerotrustchain.atlassian.net/browse/SCRUM-75) est reproduit dans
la suite et attend un correctif séparé ; le test `finding` décrit le comportement vulnérable actuel.

### 4 Voir le cycle admission, suspension et réactivation

```powershell
npm --prefix contracts run demo
```

La démonstration déploie une instance dans une simulation éphémère, choisit un gouverneur distinct du déployeur, admet un compte, le suspend puis le réactive. Les adresses affichées sont celles de la simulation ; aucune transaction n'est envoyée à Besu. L'instance disparaît à la fin du processus.

### 5 Déployer le socle sur Besu

Voir [tools/chain/README.md](../tools/chain/README.md). Le déploiement utilise le vrai `PublicationRegistry` ; l'option `--allow-mock` a été supprimée (SCRUM-22).

Les scripts npm passent par `scripts/run.mjs`, qui lance Node avec une liste d'arguments sans shell. Cela permet aussi d'utiliser ce dépôt sous Windows lorsque son chemin contient `&`.

## Lire le code

| Fichier | Responsabilité |
|---|---|
| [`src/interfaces/IOrganizationRegistry.sol`](src/interfaces/IOrganizationRegistry.sol) | Interface du registre des organisations |
| [`src/OrganizationRegistry.sol`](src/OrganizationRegistry.sol) | Admission, suspension et réactivation |
| [`test/OrganizationRegistry.test.js`](test/OrganizationRegistry.test.js) | Tests d'accès et d'invariants du registre des organisations |
| [`src/interfaces/IPublicationRegistry.sol`](src/interfaces/IPublicationRegistry.sol) | Interface du registre des publications |
| [`src/PublicationRegistry.sol`](src/PublicationRegistry.sol) | Publications, versions, droits et retrait |
| [`test/PublicationRegistry.test.js`](test/PublicationRegistry.test.js) | Tests des invariants US-011 |
| [`abi/`](abi/) | ABI exportées pour les deux contrats |
| [`deploy/core.json`](deploy/core.json) | Ordre et paramètres du déploiement du socle |

## Gouvernance multi-signatures (US-063)

`src/ConsortiumGovernance.sol` peut remplacer l'adresse unique de gouvernance : M membres sur N doivent approuver
chaque admission, suspension ou réactivation ([ADR-002](../Docs/adr/ADR-002-gouvernance-multisignatures.md)).

```powershell
python tools/chain/deploy_core.py deploy --config contracts/deploy/core-multisig.json --deployer-key-file <clé hors dépôt> --governance-members 0x…,0x…,0x…,0x… --governance-threshold 3
```

## Limites

Les contrats n'effectuent ni chiffrement, ni transfert de fichiers, ni validation de véracité des IOC. Ils stockent une empreinte et des métadonnées minimales ; les paquets restent hors chaîne. Le contrat ne prouve pas que les IOC sont vrais. Les identifiants opaques réels doivent être générés par CSPRNG hors chaîne.
