# US-013 / SCRUM-23 — Soumettre une transaction signée depuis le service blockchain

Première livraison le 5 décembre 2026 (branche `SCRUM-23-us-013-transactions`, déjà dans `develop`) : gouvernance réelle, publications refusées faute de `PublicationRegistry`. **Finalisation le 9 décembre 2026** (branche `SCRUM-23-us-013-commandes-publication`, créée depuis `SCRUM-22-us-012-registre-publications`) : `publish` et `withdraw` sont envoyées au vrai `PublicationRegistry` (SCRUM-21 / US-011), signées par le compte de publication de l'organisation. Relecture par un autre membre à faire.

Prérequis utilisés tels quels, sans réécriture : `OrganizationRegistry` (SCRUM-14 / US-007) et `PublicationRegistry` (SCRUM-21 / US-011), déployés par deploy-core (SCRUM-22).

## Commandes

| Commande | Fonction du contrat | Compte signataire | Appelant habilité | Contrôles avant envoi |
|---|---|---|---|---|
| `publish`, version 1 | `publishV1(publication_id, ciphertext_hash, recipients)` | compte de publication de l'organisation (`TX_KEY_FILE`) | `service:sharing` | `previous_version` absente ; clé présente ; manifeste et chain_id ; simulation (`requireActivePublisher`, destinataires actifs, empreinte unique) |
| `publish`, version n > 1 | `publishNextVersion(publication_id, n - 1, ciphertext_hash, recipients)` | idem | `service:sharing` | `previous_version = n - 1` ; simulation (auteur, version précédente) |
| `withdraw` | `withdrawPublication(publication_id)` | idem | `service:sharing` | `version` = dernière version enregistrée (409 sinon) ; simulation (auteur, publication active) |
| `assess` | **aucune** : US-011 ne définit pas de fonction d'évaluation | — | `service:sharing` | refus 503 `CHAIN_UNREACHABLE` avant tout envoi : **bloqué** |
| `register_org`, `suspend_org`, `reactivate_org` | `OrganizationRegistry` (inchangé depuis le 5 décembre) | compte de gouvernance (`GOVERNANCE_KEY_FILE`) | `service:admin` | `governance()` = compte configuré |

## Statut par critère

Légende : **réel** = démontré sur le réseau Besu QBFT avec les vrais contrats ; **simulé** = chaîne simulée (tests unitaires) ; **bloqué** = dépend d'un élément non livré.

| Critère | Statut | Preuve |
|---|---|---|
| CA1 — commande signée par A confirmée avec l'adresse de A comme auteur | **Réel** : `publish` v1 envoyée par l'instance de A (`service:sharing`), confirmée ; `from` de la transaction = A, signature récupérée de la transaction brute = A ; `getVersion()` : `authorAccount` = A, `authorOrgId` = org A, empreinte et destinataire = ceux de la commande. Version 2 (`publishNextVersion`) et `withdraw` signées par A, confirmées ; preuves de la version 1 conservées après retrait. Gouvernance signée par D toujours confirmée avec D. | [e2e](e2e-ledger-2026-12-09.json) : 5 contrôles ; tests `test_publication_v1_signee_par_le_compte_de_publication`, `test_version_suivante…`, `test_retrait_de_la_derniere_version` |
| CA2 — deux commandes concurrentes, pas le même nonce | **Réel** : 5 publications parallèles signées par A → nonces 2 à 6, distincts et consécutifs, toutes confirmées ; 6 commandes parallèles de D, idem ; reprise idempotente = 1 transaction. **Simulé** : 10 publications avec nonce du nœud en retard ; comptes A et D avec des nonces indépendants | e2e : 3 contrôles ; `test_publications_concurrentes_nonces_distincts`, `test_gouvernance_et_publication_ont_des_nonces_independants` |
| CA3 — revert ou attente jamais présentés comme confirmés | **Réel** : réponse immédiate `submitted` sans `confirmed_at` (publication et gouvernance) ; même publication v1 envoyée deux fois en parallèle → une `confirmed`, l'autre `reverted` (reçu de statut 0, `PublicationAlreadyExists`) ; publication existante détectée à la simulation → `failed`, aucune transaction. **Simulé** : publication revertée (`NotPublicationAuthor`) jamais confirmée, attente prolongée sans reçu | e2e : 8 contrôles ; `test_publication_revertee_jamais_confirmee` |
| CA4 — clé absente, mauvais chain_id ou appelant non autorisé refusé avant envoi, sans fuite | **Réel**, nonce inchangé à chaque refus : instance A sans clé de transaction → 403 ; `CHAIN_ID` 1337 → 503 ; administration sur une publication → 403 ; appelant inconnu ou sans jeton → 401 ; versions incohérentes → 422 ; retrait d'une ancienne version → 409 ; compte de B (membre actif, non auteur) sur la publication de A → refus à la simulation `NotPublicationAuthor`, 0 transaction ; refus de gouvernance du 5 décembre rejoués. Aucune des clés A, B, D dans les réponses, les journaux ou le rapport. | e2e : 12 contrôles ; tests unitaires de refus et `test_publication_cle_jamais_exposee` |
| Commande `assess` | **Bloqué** : aucune fonction d'évaluation dans `PublicationRegistry` (US-011). La commande est validée puis refusée explicitement (503) avant tout envoi ; 0 transaction. | e2e : liste `blocked` du rapport ; `test_evaluation_refusee_avant_envoi` |

Rapport e2e : [e2e-ledger-2026-12-09.json](e2e-ledger-2026-12-09.json) — Besu QBFT 4 nœuds neuf, chain_id 20261, **28/28 contrôles réels**, `assess` listé à part comme bloqué. Deux exécutions consécutives : 28/28. Scan des preuves : 0 clé privée, 0 chemin de secret. L'ancien rapport du 5 décembre ([e2e-ledger-2026-12-05.json](e2e-ledger-2026-12-05.json)) est conservé comme historique.

L'application est lancée **en processus** (pile ASGI réelle : middleware ztc_auth, jetons d'appelant Ed25519, routes FastAPI, SQLite) contre le nœud Besu réel ; elle n'a pas été lancée dans son conteneur pour l'e2e. Tests unitaires du service blockchain : 96 réussis sur l'hôte ; 117 dans l'image (avec ceux de `ztc_chain`), lancés par `docker compose run` dans un projet séparé, car l'étape de construction de la CI locale n'a pas pu télécharger l'image `node:22-alpine` du frontend (Docker Hub injoignable depuis Docker, délai DNS dépassé).

## Décisions

- **Compte signataire** : publications signées par le compte de transaction de l'organisation (`TX_KEY_FILE`), gouvernance par `GOVERNANCE_KEY_FILE` ; chaque compte a son verrou et son suivi de nonce.
- **Versions** : le contrat calcule le numéro de version ; l'adaptateur refuse avant envoi une commande dont `version` et `previous_version` ne se suivent pas, pour que la version confirmée soit celle demandée.
- **Retrait** : `withdrawPublication` retire la publication entière ; seule la dernière version peut être citée (409 sinon), pour qu'un retrait demandé sur une ancienne version ne retire pas silencieusement les suivantes.
- **Évaluation** : aucune fonction n'est inventée ; `assess` reste refusée tant qu'un contrat d'évaluation n'existe pas.
- **Ancien environnement** : un manifeste où `PublicationRegistry` est absent ou marqué `mock` est refusé (503) avant tout envoi.
- **Appelants** : jetons Ed25519 par service appelant ; habilitation par action en plus des `x-roles` (gouvernance → `service:admin`, publications → `service:sharing`).

## Reste à faire hors de ce ticket

- Fonction ou contrat d'évaluation (non défini par US-011) : brancher `assess` quand il existera.
- Appel depuis le service `sharing` (orchestration de la publication), distribution des clés publiques des appelants, montage des fichiers de clé dans Compose.
- Relecture par un autre membre.
