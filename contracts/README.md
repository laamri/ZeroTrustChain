# Registre des organisations US 007

Ticket : **SCRUM-14 / US-007**. Le contrat `OrganizationRegistry` associe un identifiant opaque à un compte de publication et applique son statut actif ou suspendu. L'ABI, les tests et la démonstration sont livrés dans ce projet. La relecture par un autre membre, prévue par la définition de terminé, reste à enregistrer. Le [déploiement du registre sur Besu a une preuve datée du 5 décembre](../Docs/evidence/US-012/README.md) ; le contrat de publication utilisé dans cette preuve reste un substitut de test US-012.

La [passation pour l'équipe](../Docs/tracking/team-handoff-us006-us007.md) décrit la reprise après fusion et les validations US-006 et US-007 restantes.

## Suivre les étapes

Les commandes ci-dessous se lancent depuis la racine du dépôt. Prérequis : **Node.js 24 ou plus récent**, npm. Version testée : Node.js 24.15.0. Docker et MISP ne sont pas nécessaires aux tests locaux.

### 1 Installer les dépendances

```powershell
npm --prefix contracts ci --no-audit --no-fund
```

`package-lock.json` fixe les versions, dont Hardhat 3.24.0, Solidity 0.8.39 et ethers 6.17.0. Le compilateur est fourni par le package `solc` verrouillé ; Hardhat utilise son chemin local sans téléchargement séparé du compilateur.

### 2 Compiler et exporter ABI

```powershell
npm --prefix contracts run compile
```

Le compilateur vérifie les sources dans `src/`. Les résultats de build restent dans `artifacts/`, ignoré par Git. Le script exporte l'interface publique dans [`abi/OrganizationRegistry.json`](abi/OrganizationRegistry.json), à versionner avec le contrat.

La compilation et la chaîne de test ciblent **London**, conformément au genesis versionné de [Besu](../infra/besu/config/qbft-config.json). Le chain_id simulé est 20261 et sa base fee initiale vaut zéro. Cela ne constitue pas un déploiement sur le réseau Besu.

### 3 Exécuter les tests

```powershell
npm --prefix contracts test
```

Les 30 tests démontrent l'admission, les refus d'accès, l'unicité des comptes et identifiants, les transitions de statut et leurs événements. Un contrat consommateur de test démontre qu'une opération protégée échoue réellement pour un compte inconnu ou suspendu. Le dernier contrôle vérifie que l'ABI publiée correspond toujours au contrat compilé ; en cas de dérive, relancer `compile` et relire la modification d'ABI.

Le pipeline ajoute les deux tests du substitut de déploiement, soit 32 tests actuellement. Il compile avec `node contracts/scripts/run.mjs build` puis teste l'ABI versionnée sans la réexporter avant le contrôle. Les différences de format JSON et de fins de ligne n'entraînent pas de faux échec.

### 4 Voir le cycle admission suspension réactivation

```powershell
npm --prefix contracts run demo
```

La démonstration déploie une instance dans une simulation éphémère, choisit un gouverneur distinct du déployeur, génère un org_id aléatoire, admet un compte, le suspend puis le réactive. Sortie attendue : autorisé `true`, puis `false`, enregistrement conservé `true`, puis autorisé `true`. Les adresses affichées sont celles de la simulation ; aucun secret n'est affiché et aucune transaction n'est envoyée à Besu. L'instance disparaît à la fin du processus.

Les scripts npm passent par `scripts/run.mjs`, qui lance Node avec une liste d'arguments sans shell. Cela permet aussi d'utiliser ce dépôt sous Windows lorsque son chemin contient `&`.

## Lire le code

| Fichier | Responsabilité |
|---|---|
| [`src/interfaces/IOrganizationRegistry.sol`](src/interfaces/IOrganizationRegistry.sol) | Méthodes, statuts, événements et erreurs publiques |
| [`src/OrganizationRegistry.sol`](src/OrganizationRegistry.sol) | Stockage et contrôle des droits |
| [`test/OrganizationRegistry.test.js`](test/OrganizationRegistry.test.js) | Critères d'acceptation et tests de refus |
| [`src/test/RegistryConsumerHarness.sol`](src/test/RegistryConsumerHarness.sol) | Consommateur de test : contrôle du vrai appelant avant l'opération |
| [`src/test/RegistryCallForwarder.sol`](src/test/RegistryCallForwarder.sol) | Relais non fiable pour tester `msg.sender` contre une confusion avec `tx.origin` |
| [`src/test/PublicationRegistryDeployMock.sol`](src/test/PublicationRegistryDeployMock.sol) | **Substitut de test** de PublicationRegistry pour deploy-core (US-012). Ce n'est pas le contrat US-011 |
| [`deploy/core.json`](deploy/core.json) | Ordre, constructeurs et contrôles du déploiement du socle (US-012) |
| [`abi/OrganizationRegistry.json`](abi/OrganizationRegistry.json) | ABI exportée pour les futurs clients |
| [`hardhat.config.ts`](hardhat.config.ts) | Compilateur et réseau local de test |

Les contrats de `src/test/` sont uniquement des auxiliaires de test. Ne pas utiliser le relais non fiable comme gouvernance.

## Fonctionnement du registre

À l'admission, deux index sont écrits : `orgId → compte/statut` et `compte → orgId`. Un identifiant ne peut donc pas recevoir un deuxième compte et un compte ne peut pas être attribué à une deuxième organisation. Toutes les vérifications précèdent les écritures ; un revert ne laisse aucun état partiel.

Le compte de gouvernance est **immuable**, défini par `constructor(initialGovernance)`. Seul `msg.sender == governance` peut admettre, suspendre ou réactiver. Le déployeur n'a pas de privilège implicite lorsqu'un autre compte est nommé gouverneur. Aucun setter ni mécanisme public d'auto-attribution du rôle n'existe. La rotation et la récupération d'un compte de gouvernance ne sont pas implémentées dans ce périmètre.

Une suspension change le statut et conserve les deux index. Le compte et l'identifiant restent réservés, l'événement d'admission reste dans l'historique, et l'événement de suspension signale la transition. La réactivation est réservée à la gouvernance et conserve les mêmes liens ; elle correspond à `reactivate_org` déjà défini dans OpenAPI.

`requireActivePublisher(msg.sender)` fournit une vérification réutilisable par les futurs contrats métier. Chaque opération protégée doit faire ce contrôle avant ses effets. Le registre seul ne contrôle pas toutes les transactions du réseau Besu.

## Limites et intégration

Le contrat stocke uniquement l'identifiant opaque, le compte et le statut ; la gouvernance est une adresse publique. Les noms, contacts, clés d'annuaire et secrets restent hors chaîne. Les identifiants réels doivent être générés par CSPRNG hors chaîne, conformément à ADR-001 ; le contrat ne peut pas vérifier leur caractère aléatoire. Les adresses syntaxiquement mal formées sont refusées à l'encodage ABI et l'adresse zéro est refusée par le contrat. Un compte de type smart contract est autorisé ; aucune vérification EOA seule n'est imposée.

L'adaptateur HTTP de `services/blockchain` reste un squelette US-002. Il n'est pas implémenté ici. La correspondance avec les actions, les statuts et les erreurs existantes est décrite dans [le contrat d'interface](../Docs/contracts/v1/organization-registry.md).

Le déploiement sur Besu est préparé par [deploy-core](../tools/chain/README.md) (SCRUM-22 / US-012, non terminé). Pour un déploiement, utiliser l'ABI et le bytecode de l'artifact compilé, vérifier le chain_id 20261 et fournir au constructeur l'adresse publique de gouvernance D prévue par US-005. Les clés de transaction de US-005 sont distinctes des clés de validateurs. Les clés privées restent dans le stockage protégé de l'opérateur, hors des fichiers de configuration versionnés et des logs. Aucun compte n'est préenregistré par le constructeur.

Les formulaires d'adhésion, utilisateurs, rôles applicatifs, nouveaux validateurs Besu et contrats de publication sont hors périmètre. La [preuve locale](../Docs/evidence/US-007/README.md) ne remplace pas la relecture par un autre membre.

## Références techniques

- [Configuration Hardhat](https://hardhat.org/docs/reference/configuration) : chemins, compilateur local et hardfork simulé.
- [Tests ethers et Mocha](https://hardhat.org/docs/guides/testing/using-ethers).
- [Configuration du compilateur Solidity](https://docs.soliditylang.org/en/latest/using-the-compiler.html#setting-the-evm-version-to-target).
