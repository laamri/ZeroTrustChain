# Relecture des 49 fichiers acceptés

Inventaire initial : `changed-files.txt`. Revue du diff et des nouveaux fichiers, rapprochée des contrats, d'ADR-001 et des tests. « Conforme » porte sur le périmètre technique observé ; la validation par un autre membre reste requise. Les changements de recette postérieurs sont listés après le tableau.

| # | Fichier | Contrôle et conclusion |
|---|---|---|
| 1 | `.github/workflows/ci.yml` | Job isolé de régression sans réseau ; pas de clé ou accès Besu injecté dans la CI. |
| 2 | `Docs/adr/ADR-001-contrats-socle.md` | D14 additif, double audience et propriétaires des clés explicites ; statut proposé conservé. |
| 3 | `Docs/contracts/public-key-directory/README.md` | Parcours local et contrôles d'admission décrits ; lien aux preuves. |
| 4 | `Docs/contracts/v1/api-owners.md` | Trois routes locales attribuées à sharing, sans chevauchement avec admin. |
| 5 | `Docs/contracts/v1/openapi/sharing.openapi.yaml` | Ajout compatible 1.1.0, commande sans clé/identité client, erreurs et réponses publiques. |
| 6 | `Docs/contracts/v1/role-matrix.md` | Rôles cohérents avec OpenAPI, validation automatique. |
| 7 | `Docs/contracts/v1/role-matrix.v1.json` | Matrice consommée par les middlewares ; seul org_admin déclare. |
| 8 | `Docs/tracking/rsa-fingerprint-compatibility.md` | Anomalie PEM/DER et migration explicite ; aucun renommage de kid. |
| 9 | `compose.yaml` | Seul contexte crypto sharing ajouté ; autres services non réécrits. |
| 10 | `reports/contracts-validation.md` | Rapport reproductible, contrôles globaux et scanner ; actualisé après revue. |
| 11 | `scripts/admin_service.py` | Sous-commande opérateur additive ; arguments structurés, aucune clé dans argv. |
| 12 | `services/admin/README.md` | Admission locale, enrôlement et exigences opérateur documentés. |
| 13 | `services/admin/app/directory/adapters.py` | Parseur complet commun ; projection approuvée et enrôlement persistant ; Besu inchangé et vérifications conservées. |
| 14 | `services/admin/app/directory/store.py` | Transactions SQLite, unicité org/clé Gateway, audit atomique et triggers immuables. |
| 15 | `services/admin/app/main.py` | Membership construit une fois avant DirectoryService ; source locale par défaut, aucun mock de production. |
| 16 | `services/admin/tests/test_directory_http.py` | Refus de factory sans admission désormais SIGNATURE_INVALID ; assertion de refus conservée. |
| 17 | `services/gateway/README.md` | Deux audiences et provenance session documentées. |
| 18 | `services/gateway/app/main.py` | Délégation émise uniquement pour la commande et org_admin ; allowlist retire les en-têtes forgés ; reprise relayée. |
| 19 | `services/sharing/Dockerfile` | Réutilise ctishare_crypto existant ; aucune clé privée de test embarquée. |
| 20 | `services/sharing/README.md` | Configuration opérateur et limites des routes décrites. |
| 21 | `services/sharing/app/config.py` | Configuration annuaire complète exigée, origine HTTPS, identifiants/chain_id validés. |
| 22 | `services/sharing/app/main.py` | Routes locales protégées par le middleware partagé ; stockage CTI conservé ; no-store. |
| 23 | `services/sharing/requirements-dev.txt` | Dépendance httpx déplacée vers runtime, sans changement de version. |
| 24 | `services/sharing/requirements.txt` | Client HTTP réellement requis en production ; version épinglée. |
| 25 | `services/sharing/tests/test_authz.py` | Nouveau POST : commande vide refusée 422 après autorisation ; assertions de rôles conservées. |
| 26 | `services/sharing/tests/test_storage.py` | Allowlist augmentée des seules routes publiques authentifiées ; refus de servir les paquets conservé. |
| 27 | `web/package.json` | Nouvelle suite annuaire incluse ; aucune dépendance ajoutée. |
| 28 | `web/src/authz.js` | Action liée à la matrice, pas de rôle inventé. |
| 29 | `web/src/main.jsx` | Écran visible depuis session org_admin autorisée ; parcours membership conservé. |
| 30 | `web/src/style.css` | Styles locaux de clé publique et adaptation mobile. |
| 31 | `Docs/contracts/public-key-directory/integration.md` | Procédure explicite d'enrôlement, liaison d'identité et déploiement ; ancien mode live corrigé par cette revue. |
| 32 | `Docs/evidence/US-020/README.md` | Résultats et limites distingués ; preuves Besu réelles ajoutées après recette. |
| 33 | `Docs/evidence/US-020/changed-files.txt` | Photographie historique des 49 fichiers, conservée telle quelle. |
| 34 | `Docs/evidence/US-020/journey.json` | Preuve historique simulée, real_besu=false conservé ; jamais utilisée comme reçu réel. |
| 35 | `Docs/evidence/US-020/verification.json` | Résultats lisibles par outil ; état de recette actualisé avec liens vers les rapports réels. |
| 36 | `compose.directory-integration.yaml` | Réseaux internes A↔D et B↔D séparés ; clé de gouvernance seulement blockchain D ; clé de requêtes seulement sharing. |
| 37 | `config/directory-integration.env.example` | Identifiants et chemins vides uniquement ; aucune valeur secrète. |
| 38 | `services/admin/app/directory/enrollment.py` | Admission, identité, compte/statut actuels, Ed25519, empreinte indépendante et séparation de clés obligatoires. |
| 39 | `services/admin/app/directory/enrollment_cli.py` | Pas de route HTTP d'import ; attestation obligatoire, lecture bornée, sorties nettoyées. |
| 40 | `services/admin/tests/test_local_admission.py` | Parcours admission/enrôlement/persistance, erreurs/clé réutilisée, concurrence, audit immuable et CLI. Doubles limités aux tests. |
| 41 | `services/gateway/tests/test_directory_delegation.py` | Audiences distinctes, identité égale, en-têtes forgés retirés, autres rôles refusés. |
| 42 | `services/sharing/app/directory.py` | Matériel existant et liaison explicite, séparation Ed25519, signature ADR-001, TLS, réponse bornée et publique. Dates impossibles/doublons JSON corrigés en revue. |
| 43 | `services/sharing/tests/test_directory.py` | Héritage PEM, clés/kid préservés, audiences, signatures/reprises, réponses filtrées, incohérences ; deux tests de revue ajoutés et CA portable. |
| 44 | `tests/directory_integration/Dockerfile` | Image de tests Python 3.12, utilisateur 10001 ; aucun mock dans les images de production. |
| 45 | `tests/directory_integration/test_journey.py` | Régression simulée avec services réels ; mode live inadéquat retiré, variables live refusées. |
| 46 | `tests/directory_integration/worker.py` | Bootstrap exclusivement test ; credentials éphémères dans /tmp, pas utilisé pour la recette Besu. |
| 47 | `web/src/DirectoryPanel.jsx` | Affiche uniquement matériel public, confirme puis relit ; reprise stable ; libellé compte corrigé. |
| 48 | `web/src/directory.js` | Références validées, corps operation_id seul, comparaison des huit champs, messages sans payload distant. |
| 49 | `web/tests/directory.test.mjs` | Commande publique minimale, références, cohérence et erreurs ; aucun secret statique. |

## Ajouts de validation

- `scripts/e2e_directory_live.py` et `tests/directory_integration/live_worker.py` : recette opérateur séparée sans mocks ; commandes propriétaire via stdin/pipes, état privé hors Git, aucune régénération, refus de manifeste incompatible, rapports publics uniquement.
- `besu-network-2026-12-09.json`, `besu-restart-2026-12-09.txt`, `besu-journey-2026-12-09.json`, `besu-refusals-2026-12-09.json` et `besu-final-state-2026-12-09.json` : observations réellement exécutées, sans clé ni jeton.
- `review-2026-12-09.md`, ce fichier, `source-review-sha256.json` et `security-review.json` : inventaire, corrections, périmètre et contrôles de fuite.

La compilation US-012 avait seulement réécrit les fins de ligne des deux ABI. Leur contenu de HEAD et les fins de ligne du checkout Windows ont été rétablis : aucun diff de smart contract/ABI n'est livré. Les modifications aux autres US se limitent aux raccords nécessaires et aux assertions des nouvelles routes ; les implémentations membership, provisionnement, blockchain, CTI et contrats Solidity restent inchangées.
