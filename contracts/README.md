# Registres Solidity ZeroTrustChain

Tickets : **SCRUM-14 / US-007** (`OrganizationRegistry`) et **SCRUM-21 / US-011** (`PublicationRegistry`). Les deux contrats, leurs interfaces, ABI et tests sont versionnés ici.

La relecture indépendante prévue par les définitions de terminé reste à enregistrer dans Jira. ADR-001 est encore indiqué « Proposé » dans son en-tête ; le contrat US-011 suit le schéma publication v1 existant sans introduire de décision cryptographique nouvelle.

## Suivre les étapes

Prérequis : **Node.js 24 ou plus récent**, npm. Version testée dans le dépôt : Node.js 24.15.0. Docker et MISP ne sont pas nécessaires aux tests locaux.

### 1 Installer les dépendances

```powershell
npm --prefix contracts ci --no-audit --no-fund
```

### 2 Compiler et exporter les ABI

```powershell
npm --prefix contracts run compile
```

Le compilateur est fixé par `contracts/hardhat.config.ts` : solc 0.8.39, cible London, optimiseur 200. Les résultats de build restent dans `artifacts/`, ignoré par Git. La commande exporte `abi/OrganizationRegistry.json` et `abi/PublicationRegistry.json`.

### 3 Exécuter les tests

```powershell
npm --prefix contracts test
```

Les tests vérifient les accès, les doublons, les transitions et les événements des deux registres. Ils vérifient également que les ABI versionnées correspondent aux contrats compilés.

### 4 Déployer le socle sur Besu

Voir [tools/chain/README.md](../tools/chain/README.md). Le déploiement utilise désormais le vrai `PublicationRegistry` ; `--allow-mock` n'est plus nécessaire.

## Lire le code

| Fichier | Responsabilité |
|---|---|
| [`src/interfaces/IOrganizationRegistry.sol`](src/interfaces/IOrganizationRegistry.sol) | Interface du registre des organisations |
| [`src/OrganizationRegistry.sol`](src/OrganizationRegistry.sol) | Admission, suspension et réactivation |
| [`test/OrganizationRegistry.test.js`](test/OrganizationRegistry.test.js) | Tests d'accès et d'invariants du registre des organisations |
| [`src/interfaces/IPublicationRegistry.sol`](src/interfaces/IPublicationRegistry.sol) | Interface du registre des publications |
| [`src/PublicationRegistry.sol`](src/PublicationRegistry.sol) | Publications, versions, droits et retrait |
| [`test/PublicationRegistry.test.js`](test/PublicationRegistry.test.js) | Tests des invariants US-011 |
| [`src/test/PublicationRegistryDeployMock.sol`](src/test/PublicationRegistryDeployMock.sol) | Ancien substitut conservé uniquement comme fixture de test ; non utilisé par le déploiement |
| [`abi/`](abi/) | ABI exportées pour les deux contrats |
| [`deploy/core.json`](deploy/core.json) | Ordre et paramètres du déploiement du socle |

## Limites

Les contrats n'effectuent ni chiffrement, ni transfert de fichiers, ni validation de véracité des IOC. Ils stockent une empreinte et des métadonnées minimales ; les paquets restent hors chaîne. Le contrat ne prouve pas que les IOC sont vrais. Les identifiants opaques réels doivent être générés par CSPRNG hors chaîne.
