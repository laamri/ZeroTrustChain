# Passation de US 006 et US 007

Création : **3 décembre 2026**. Actualisation : **5 décembre 2026**, correctifs de revue dans `fix/sprint-1-review`, depuis `develop` à `38fecb8`. Implémentation initiale du registre : commit `4f8717cdb4535384de58eae588976b7cfcb13753`.

Le registre Solidity, son ABI et ses 30 tests sont livrés ; deux tests supplémentaires couvrent le substitut de déploiement. **La relecture par un autre membre reste à enregistrer.** Le [rapport US-012](../evidence/US-012/README.md) apporte une preuve de déploiement du registre sur Besu, avec un substitut pour PublicationRegistry. Pour **US-006**, A a été vérifiée et la mise en service de B distante reste différée par accord de l'utilisateur ; l'isolation A/B reste à démontrer. Le [guide MISP](../../infra/misp/README.md) décrit maintenant les images figées, les secrets, les URLs, les ressources et le chargement du corpus.

## Ce qui est disponible

| Élément | État et point d'entrée |
|---|---|
| Registre des organisations | [Guide du projet contracts](../../contracts/README.md), [contrat](../../contracts/src/OrganizationRegistry.sol), [ABI](../../contracts/abi/OrganizationRegistry.json) |
| Validation US-007 | [30 tests locaux et correspondance aux critères](../evidence/US-007/README.md) ; admission, refus, doublons, suspension, historique et réactivation vérifiés |
| Interface partagée | [Méthodes, statuts, événements et erreurs](../contracts/v1/organization-registry.md) ; état de l'adaptateur dans [services/blockchain](../../services/blockchain/README.md) |
| Corpus US-004 | [12 fixtures valides et 8 invalides](../../tests/fixtures/cti/README.md), [manifeste et UUID](../../tests/fixtures/cti/manifest.json) |
| MISP A sur le PC vérifié | [Preuve du chargement](../evidence/US-004/README.md) : 12 événements du corpus, 27 attributs, plus l'événement local préexistant ; second chargement sans ajout |
| Persistance et diagnostics MISP A | [Preuves US-006](../evidence/US-006/README.md) ; 13 événements conservés après redémarrage de la pile, diagnostic de mauvaise DB testé |
| MISP B distante | Pas encore démarrée ni vérifiée ; prévoir son événement local distinct |

**Une fusion Git ne copie pas les bases MISP, les volumes Docker, les fichiers `.env` ou les secrets locaux.** Les événements sont versionnés sous forme de fixtures JSON ; ils ne sont pas automatiquement ajoutés à MISP lorsqu'un collègue récupère le code. Les identifiants numériques MISP de nos preuves sont locaux : comparer les événements par leurs UUID du manifeste.

## Reprendre après la fusion dans develop

Depuis la racine du dépôt, avec Node.js 24 ou plus récent :

```powershell
git switch develop
git pull --ff-only origin develop
npm --prefix contracts ci --no-audit --no-fund
npm --prefix contracts run compile
npm --prefix contracts test
npm --prefix contracts run demo
```

Résultat attendu : **32 tests réussis** (30 registre + 2 substitut), ABI conforme au contrat compilé, puis démonstration avec les résultats `true → false → true` pour le droit de publier et un enregistrement conservé. `No contracts to compile` signifie que le build est déjà à jour.

La démonstration utilise une blockchain temporaire Hardhat. Les adresses affichées ne sont pas des adresses de contrat déployé sur Besu et disparaissent avec la simulation. Aucun MISP distant n'est nécessaire pour exécuter ces commandes.

## Suite de US 006 sur MISP B

1. Définir le PC de B, son URL réelle et l'accès réseau de laboratoire ou VPN. Les URLs du [guide MISP](../../infra/misp/README.md) sont les valeurs locales du template, pas des endpoints distants déjà déployés.
2. Reprendre la configuration corrigée et le guide : images figées, bindings loopback et secrets obligatoires. Les anciens écarts de l'[audit US-006](../evidence/US-006/README.md) sont conservés comme preuve historique. Vérifier les nouveaux digests sur la pile cible avant sa recette.
3. Donner à B sa configuration, ses comptes, ses secrets, sa base et ses volumes propres. Deux instances sur le même PC demandent des ports hôte distincts ; sur deux PC différents, elles peuvent utiliser les mêmes ports locaux.
4. Créer sur B un événement de test synthétique distinct, puis relever son UUID. Conserver B sans copie du corpus A pour le contrôle initial d'isolation.
5. Vérifier que les événements du corpus A sont absents de B avant import autorisé et que l'événement local de B reste absent de A. Redémarrer B sans supprimer les volumes et vérifier la persistance de son événement.
6. Documenter les URLs réelles, ressources observées, commandes et gestion des clés API. Ajouter les preuves expurgées sous `Docs/evidence/US-006/` et faire relire la livraison.

Pour charger le corpus sur une nouvelle instance **A**, après configuration de sa propre clé dans `MISP_API_KEY` :

```powershell
python scripts/seed_misp.py validate
python scripts/seed_misp.py seed --url <URL_MISP_A> --insecure
```

`<URL_MISP_A>` est à remplacer par l'URL réelle ; `--insecure` concerne le certificat autosigné du laboratoire. Relancer le même chargement doit produire zéro nouvel événement. Ne pas utiliser cette commande pour remplir B avant le test d'isolation.

Les fixtures actuelles ont `distribution=0`. Leur import dans A est vérifié, mais leur politique doit encore être alignée avec les contrats avant une démonstration de partage A vers B : le manifeste autorise B pour 11 cas alors que les contrats refusent le partage d'une distribution 0. Le chargeur ne modifie pas les événements déjà présents ; changer le JSON local puis relancer ne corrigera pas leur distribution dans MISP.

## Suite de US 007

Faire relire le [contrat](../../contracts/src/OrganizationRegistry.sol), son [interface](../../contracts/src/interfaces/IOrganizationRegistry.sol), ses [tests](../../contracts/test/OrganizationRegistry.test.js) et les [règles d'intégration](../contracts/v1/organization-registry.md). Enregistrer le nom du relecteur et le lien de revue ou de PR dans le ticket SCRUM-14 ; ne pas considérer la fusion seule comme une preuve de relecture.

Pour poursuivre la vérification d'intégration sur Besu, en complément de la preuve de déploiement existante :

1. Préparer ou reprendre le [réseau US-003](../../infra/besu/README.md) et vérifier le chain_id 20261.
2. Compiler le registre avec la cible London livrée. Utiliser l'ABI et le bytecode de l'artifact généré sous `contracts/artifacts/`, puis déployer **OrganizationRegistry** avec l'adresse publique de gouvernance D issue de US-005. Ne pas déployer les auxiliaires de `src/test/` comme contrats de production.
3. Utiliser le [script deploy-core et son guide](../../tools/chain/README.md), puis enregistrer l'adresse réelle, le chain_id, la transaction, le gouverneur public et la révision déployée. `compile`, `test` et `demo` restent des commandes locales ; le substitut PublicationRegistry de US-012 n'est pas un contrat métier livré.
4. Vérifier une admission par D, un refus d'administration par un compte ordinaire, un doublon refusé et une suspension qui conserve l'admission et émet son événement. Garder les preuves sous `Docs/evidence/US-007/`.

La gouvernance du registre est immuable. Les clés privées restent dans le stockage protégé de l'opérateur selon le [guide US-005](../security/secrets-guide.md). Les statuts `pending/rejected` restent hors chaîne ; le registre ne stocke que les admissions actives ou suspendues. Les futures opérations métier devront appeler le contrôle du registre avec le véritable `msg.sender`.

## Statuts à transmettre

| Story | Formulation de transmission |
|---|---|
| US-006 / SCRUM-18 | A vérifiée ; guide et configuration corrigés ; validation des nouveaux digests sur la pile cible à faire ; B distante et isolation différées |
| US-007 / SCRUM-14 | Implémentation, ABI, documentation, 30 tests du registre et preuve de déploiement Besu livrés ; relecture encore à enregistrer |

Ces descriptions sont des états techniques de transmission et ne modifient pas automatiquement Jira. Le [relevé initial du backlog](backlog.md) est historique ; utiliser les preuves et cette passation pour la suite du travail.
