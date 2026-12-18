# Preuves US-014 — déposer et suivre une demande d'adhésion

Date : **9 décembre 2026**. Ticket : SCRUM-25. Branche : `SCRUM-25-us-014-demande-adhesion`, depuis `develop` (`a0fcc8b`, service admin de US-020 fusionné). Environnement : Windows 11 ; Python 3.14 en environnement virtuel dédié, puis Docker 29.9 (images Python 3.12 et Node 22 du dépôt).

Aucun jeton de suivi, clé privée ou donnée personnelle réelle ne figure dans ces preuves. Les tests créent leurs clés et jetons à la volée.

## Décision et contrat

Le demandeur n'a pas de compte. Le dépôt reste anonyme et renvoie un **jeton de suivi** opaque de 256 bits, affiché une seule fois. Seule son empreinte SHA-256 est stockée. Aucun rôle n'est ajouté à US-009. Modifications du [contrat admin v1](../../contracts/v1/openapi/admin.openapi.yaml), validées avant implémentation :

| Route | Accès | Changement |
|---|---|---|
| `POST /api/v1/admin/membership-requests` | anonyme | réponse : `tracking_token`, `tracking_expires_at` |
| `GET /api/v1/admin/membership-requests` | coordinator | nouvelle : demandes à traiter, filtre `status` |
| `GET /api/v1/admin/membership-requests/{request_id}` | coordinator | réponse détaillée définie |
| `GET /api/v1/admin/membership-requests/{request_id}/status` | jeton de suivi (`x-roles: anonymous`) | nouvelle : statut et dates seulement |

Valeurs retenues : jeton valable **90 jours** ; **5 dépôts par heure** et **30 lectures de suivi par minute** par adresse cliente ; doublon actif = demande `pending` avec le même compte de publication, la même raison sociale (casse et espaces ignorés) ou le même e-mail de contact ; colonne `tracking_revoked_at` sans route de révocation.

## Critères d'acceptation

| Critère | Tests automatisés | Verdict |
|---|---|---|
| 1. Une demande valide reçoit un identifiant et un statut en attente | `test_valid_request_gets_identifier_pending_status_and_one_time_token`, `test_responses_match_the_contract` | Vérifié en tests |
| 2. Le demandeur ne voit pas les justificatifs des autres entreprises | `test_requester_cannot_read_another_request_with_its_token`, `test_tracking_response_never_contains_supporting_data`, `test_tracking_token_does_not_open_coordinator_routes`, `test_only_the_coordinator_sees_supporting_data` | Vérifié en tests |
| 3. Une demande en attente ne permet ni publication ni récupération de paquets | `test_pending_request_grants_no_publication_or_package_right` : aucune entrée d'annuaire ni admission approuvée, le jeton de suivi est refusé par l'annuaire | Vérifié en tests |
| 4. Soumission invalide ou doublon actif refusés avec explication, sans état incohérent | `test_invalid_requests_are_refused_with_pointers_and_store_nothing` (10 cas), `test_active_duplicate_is_refused_on_each_identity_field`, `test_concurrent_duplicates_create_a_single_request` (8 dépôts simultanés → 1 créé), `test_decided_request_no_longer_blocks_a_new_one` | Vérifié en tests |
| Jeton : expiré, révoqué, mal formé, autre demande → même refus 401 | `test_expired_revoked_and_malformed_tokens_are_refused_identically`, `test_tracking_token_is_stored_only_as_a_digest` | Vérifié en tests |
| Limitation des soumissions répétées | `test_repeated_submissions_are_rate_limited`, `test_tracking_reads_are_rate_limited` | Vérifié en tests |
| Relais par la passerelle du coordinateur | `services/gateway/tests/test_relay_admin.py` (5 tests) : dépôt relayé sans aucun identifiant, suivi relayé avec le seul jeton du client, routes coordinateur avec session et jeton de service `aud=ztc:admin` | Vérifié en tests |
| Écran demande, suivi et liste coordinateur | `web/tests/membership.test.mjs` (5 tests, dont l'empreinte DER/SPKI comparée à l'exemple v1) ; compilation Vite réussie ; parcours manuel sur `http://org-d.localhost:5173` (voir plus bas) | Vérifié en tests et dans le navigateur |

## Commandes et résultats du 9 décembre 2026

| Commande | Résultat |
|---|---|
| `python tools/contracts/validate.py` | 108/108 contrôles réussis |
| `python scripts/admin_service.py test` | 56 tests OK, dont 19 nouveaux pour US-014 (un champ manquant est désigné par son propre pointeur, par exemple `/contact_email`) |
| `pytest -q services/gateway/tests` (PYTHONPATH `libs/ztc_auth`) | 67 réussis, dont 5 nouveaux |
| `pytest -q libs/ztc_auth/tests` | 62 réussis |
| `python -m unittest discover -s tests -t .` | 56 tests OK |
| `python -m unittest discover -s tests/directory_contract` | OK |
| `docker compose run --rm --no-deps --entrypoint npm web test` | 11 réussis, dont 5 nouveaux |
| `docker compose run --rm --no-deps --entrypoint npm web run build` | compilation réussie (27 modules) |
| Image `services/admin`, cible `test` : `docker run --rm --read-only --tmpfs /tmp zerotrustchain-admin:test` | 56 tests OK |
| Image `services/admin`, cible `runtime` | matrice des rôles chargée depuis l'image ; module `app.membership` importé |
| `docker compose run --rm --no-deps --entrypoint python gateway-org-d -m pytest -q -p no:cacheprovider` | 129 réussis (passerelle et `ztc_auth`) |
| `docker compose run --rm --no-deps --entrypoint python {cti,sharing,blockchain}-org-a -m pytest -q` | 44, 165 (2 ignorés) et 97 réussis : la matrice des rôles modifiée ne change rien pour ces services |

## Pile Docker Compose

Le service `admin-org-d` (HTTPS, port 8444, réseau `org-d` seulement) est ajouté à `compose.yaml`. Le conteneur `admin-tls-init` exécute `scripts/dev_admin_tls.py` : il crée un certificat de développement de 30 jours signé par une autorité jetable dont la clé privée n'est pas conservée. `gateway-org-d` vérifie ce certificat avec `ca.pem` (`ADMIN_CA_FILE`) et relaie `/api/v1/admin/*` vers `ADMIN_URL`. Aucun certificat ni aucune clé n'est écrit dans le dépôt. Les passerelles A et B ne sont pas modifiées.

| Étape | Résultat |
|---|---|
| `docker compose up -d --build` | 12 services sains, `admin-tls-init` terminé avec le code 0 |
| `docker compose exec -T gateway-org-d python -m app.accounts create --username coordinateur-e2e --role coordinator --password-stdin` | compte de test créé ; mot de passe aléatoire, jamais affiché |
| `python scripts/e2e_membership.py --coordinator coordinateur-e2e --report Docs/evidence/US-014/e2e-membership-2026-12-09.json` | 12/12 contrôles réussis par le front Vite (5173), Nginx, `gateway-org-d` et `admin-org-d` : [rapport](e2e-membership-2026-12-09.json), sans jeton, cookie ni mot de passe |
| Parcours manuel dans le navigateur (`http://org-d.localhost:5173`) | dépôt d'une demande avec les clés publiques de l'exemple v1 → identifiant, statut « En attente », jeton affiché une fois ; suivi avec l'identifiant et le jeton → statut et dates ; connexion `coordinateur-e2e` → liste des demandes en attente et détail ([capture](navigateur-file-coordinateur.jpg)) ; déconnexion |

## Non vérifié et limites

- **Certificat de développement** : `admin-tls-init` ne sert qu'à la pile locale. Hors développement, l'opérateur fournit les certificats (US-020).
- **Limitation par adresse derrière la passerelle** : le service admin ne fait pas confiance aux en-têtes de proxy. Les dépôts relayés par `gateway-org-d` partagent donc une même adresse cliente, et la limite de 5 dépôts par heure devient globale.
- Relecture par un autre membre à faire.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
