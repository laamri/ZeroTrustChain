# Validation locale du registre US 007

**Actualisation du 5 décembre 2026 :** le [rapport US-012](../US-012/README.md) apporte désormais une preuve de déploiement d'OrganizationRegistry sur Besu. Le contrat PublicationRegistry de ce scénario reste un substitut de test. Les résultats ci-dessous conservent la validation locale du 3 décembre. Le contrôle d'ABI compare maintenant le contenu JSON et accepte les fins de ligne Windows ; la relecture par un autre membre reste à enregistrer.

Date : **3 décembre 2026**. Ticket : SCRUM-14. Branche : `SCRUM-14-us-007-organization-registry`. Base : `052bea342073d2237c5e8d1fae9d955ea88c8aa4`. L'implémentation est maintenant enregistrée dans le commit `4f8717cdb4535384de58eae588976b7cfcb13753`.

Le registre est implémenté, son ABI est exportée et **30 tests passent** dans une EVM London simulée. La démonstration locale confirme le cycle admission, suspension et réactivation. La relecture par un autre membre reste à enregistrer. Le déploiement sur Besu est une vérification d'intégration séparée encore à réaliser ; cette preuve ne revendique pas un déploiement réel et ne marque pas la story Done.

Le [relevé JSON de validation](validation-2026-12-03.json) conserve le contexte de l'exécution initiale avant commit, d'où son champ `working_tree_changes=true`. La [passation de l'équipe](../../tracking/team-handoff-us006-us007.md) décrit les prochaines vérifications.

## Résultats

| Contrôle | Résultat |
|---|---|
| `npm --prefix contracts run compile` | Quatre sources Solidity compilées avec solc 0.8.39, cible London ; ABI exportée |
| `npm --prefix contracts test` | 30 tests réussis ; ABI publiée identique à l'artifact compilé |
| `npm --prefix contracts run demo` | Admission autorisée true ; suspension false ; enregistrement conservé true ; réactivation true |
| Compatibilité configurée | Compilateur et simulateur London ; chain_id de test 20261 ; base fee initiale zéro |
| Dépendances | Versions directes exactes et verrou npm livré |

Ces résultats correspondent aux commandes npm du projet `contracts/`. Les mêmes commandes sont exposées depuis la racine avec `npm --prefix contracts` et par les cibles Makefile `registry-build`, `registry-test`, `registry-demo`.

## Correspondance aux critères

| Critère | Preuve dans les tests |
|---|---|
| 1. Admission valide par la gouvernance, compte unique et organisation active | Vérification des deux index, du statut, du compte autorisé et de l'événement d'admission ; deux organisations indépendantes |
| 2. Compte ordinaire incapable d'administrer ou de s'attribuer la gouvernance | Refus des trois commandes ; gouvernance distincte du déployeur ; adresse fournie ne permet pas l'usurpation ; relais avec tx.origin gouvernance refusé ; tentative de self-grant refusée |
| 3. Doublons et adresses invalides rejetés sans état partiel | ID et compte déjà liés refusés, y compris après suspension ; zéro et entrées ABI mal formées refusés ; transaction de doublon avec gas explicite revert sans nouvelle admission |
| 4. Suspension modifie les droits et conserve l'historique | Statut suspendu, index conservés, événements vérifiés ; opération consommatrice refusée après suspension et réautorisée après réactivation ; autre organisation toujours autorisée |

Les tests de consommateur sont un exemple de contrôle d'accès. Ils ne réimplémentent pas les futurs contrats métier de publication. Les identifiants fixes et les comptes de simulation sont uniquement des fixtures de test.

## Livrables et limites

- [Contrat](../../../contracts/src/OrganizationRegistry.sol), [interface](../../../contracts/src/interfaces/IOrganizationRegistry.sol) et [ABI](../../../contracts/abi/OrganizationRegistry.json).
- [Suite de tests](../../../contracts/test/OrganizationRegistry.test.js) et [démonstration](../../../contracts/scripts/demo.ts).
- [Guide étape par étape](../../../contracts/README.md) et [règles d'intégration](../../contracts/v1/organization-registry.md).

La gouvernance est immuable. Aucune clé privée, donnée personnelle, clé d'annuaire ou donnée CTI n'est stockée dans le registre. La rotation de gouvernance et celle des comptes de publication ne sont pas implémentées. Une admission n'est pas effacée par suspension.

Le service FastAPI reste le squelette existant : les routes métier, la signature des transactions, l'idempotence des tâches HTTP et l'indexation des logs ne font pas partie de cette implémentation. Aucun conteneur MISP n'a été modifié pour ce travail. La réactivation est incluse pour correspondre à l'interface OpenAPI existante.
