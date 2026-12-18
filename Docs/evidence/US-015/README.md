# Preuves US-015 — approuver une entreprise et lier son compte au registre

Date : **9 décembre 2026**. Ticket : SCRUM-26. Branche : `SCRUM-26-us-015-approbation`, depuis `develop` (`5fcae86`, US-014 fusionnée). Environnement : Windows 11, Docker (images Python 3.12 et Node 22 du dépôt).

Aucune clé privée, signature réelle, jeton de suivi ni donnée personnelle réelle ne figure dans ces preuves. Les tests créent leurs comptes Ethereum et leurs jetons à la volée.

## Décision et contrat

Validés avant implémentation : [contrat admin v1](../../contracts/v1/openapi/admin.openapi.yaml) et [ADR-001 D13](../../adr/ADR-001-contrats-socle.md).

| Route | Accès | Changement |
|---|---|---|
| `POST /api/v1/admin/membership-requests/{request_id}/account-challenge` | jeton de suivi | nouvelle : message `CTI-SHARE/v1\|account-proof\|chain_id\|registre\|request_id\|compte\|empreinte du dossier\|nonce\|expiration` (nonce 256 bits, 15 minutes, usage unique) |
| `POST /api/v1/admin/membership-requests/{request_id}/account-proof` | jeton de suivi | nouvelle : signature EIP-191 du compte de publication |
| `PATCH /api/v1/admin/membership-requests/{request_id}` | coordinator, `Idempotency-Key` | décision définie : `approve` (motif, `org_slug`, `documents_verified: true`) ou `reject` (motif) ; réponse 202 |
| `GET .../{request_id}` et `.../status` | inchangé | statut `approving`, preuve, admission (transaction), historique ; `account_proof_verified` pour le demandeur |

États : `pending` → `approving` → `approved` seulement après transaction confirmée **et** lecture concordante d'`OrganizationRegistry` (même `org_id`, même compte, actif). Résultat inconnu : reste `approving`. Échec définitif vérifié : retour en `pending`, même `org_id` à la tentative suivante.

## Critères d'acceptation

| Critère | Tests automatisés (`services/admin/tests/test_admission.py` sauf mention) | Verdict |
|---|---|---|
| 1. Seul le coordinateur approuve ou refuse une demande en attente | `test_only_the_coordinator_decides` (sans jeton, reader, contributor, org_admin), `test_reasoned_rejection_is_final`, `test_decision_requires_a_session_and_forwards_the_idempotency_key` (passerelle) | Vérifié en tests |
| 2. L'entreprise n'est active qu'après admission dans `OrganizationRegistry` | `test_company_becomes_active_only_once_admitted_in_the_registry` (confirmée mais absente, autre compte, suspendue → toujours `approving`), `test_unreadable_registry_keeps_the_request_approving` | Vérifié en tests |
| 3. Compte déjà associé, compte non contrôlé ou transaction échouée n'activent pas la demande | `test_reverted_transaction_returns_to_pending_and_retry_keeps_the_org_id` (`PublisherAlreadyRegistered`), `test_refusal_by_the_blockchain_service_is_a_definitive_failure`, `test_approval_preconditions_are_enforced_before_any_transaction` (sans preuve → 409), `test_invalid_proofs_are_refused_identically_and_nonces_are_single_use` (autre signataire, nonce réutilisé, expiré, d'une autre demande, message modifié), `test_duplicates_stay_blocked_during_approval_and_an_approved_account_is_never_reused` | Vérifié en tests |
| 4. Une reprise retrouve l'admission existante | `test_unknown_result_stays_approving_and_is_resumed_without_duplicate`, `test_failed_send_that_finally_landed_is_found_on_resume`, `test_restart_resumes_the_existing_admission`, `test_concurrent_approvals_start_a_single_admission` (8 approbations simultanées → 1 transaction), `test_idempotency_key_reuse_with_another_body_or_request_is_refused` | Vérifié en tests |
| 4. L'audit garde décision et transaction sans exposer les justificatifs dans le registre | `test_audit_keeps_decision_and_transaction`, `test_registry_receives_only_the_opaque_identifier_and_the_account` | Vérifié en tests |
| Migration de la base US-014 | `MigrationTest` : demandes et jetons de suivi conservés, contraintes v2 appliquées ; vérifié aussi sur la base de la pile (`user_version` 2, 2 demandes conservées) | Vérifié |
| Client du service blockchain | `test_admission_ledger.py` : jeton `service:admin` vérifiable avec `admin.pub`, `Idempotency-Key` = `operation_id`, erreurs 4xx/5xx distinguées, contexte de chaîne lu dans le manifeste | Vérifié en tests |
| Conformité au contrat | `test_membership_contract.py` : schémas de décision et de preuve identiques au contrat, réponses validées | Vérifié en tests |
| Écran coordinateur et preuve demandeur | `web/tests/membership.test.mjs` (2 nouveaux tests), compilation Vite ; parcours manuel ci-dessous | Vérifié en tests et dans le navigateur |

## Commandes et résultats du 9 décembre 2026

| Commande | Résultat |
|---|---|
| `python tools/contracts/validate.py` | 108/108 contrôles réussis |
| Tests admin (image `--target test`) | 85 tests OK |
| `pytest -q` dans l'image `gateway-org-d` | 132 réussis |
| `npm test` et `npm run build` dans l'image `web` | 13 réussis ; compilation réussie |
| `docker compose config --quiet` puis `docker compose up -d --build` | 13 services démarrés, `blockchain-org-d` sain |
| Parcours manuel dans le navigateur (`http://org-d.localhost:5173`) | voir la section suivante |
| Appel `register_org` depuis `admin-org-d` vers `blockchain-org-d` | jeton admin accepté (503 `CHAIN_UNREACHABLE`, aucun registre configuré) ; faux jeton refusé (401) |

## Parcours manuel du 9 décembre 2026

Pile Compose démarrée, plus un fichier de surcharge local hors dépôt pour `admin-org-d` : manifeste d'exemple v1 (`CHAIN_MANIFEST_FILE`) et une adresse RPC sans nœud (`CHAIN_RPC_URL`), car la configuration de l'annuaire exige les deux ensemble. Aucun registre n'est donc joignable. Deux demandes de test déposées, chacune avec un compte Ethereum de test créé pour l'occasion. Compte coordinateur de test `coordinateur-us015`, désactivé à la fin. La configuration normale a ensuite été rétablie.

1. **Demandeur.** Suivi avec l'identifiant et le jeton : « En attente », « Contrôle du compte : À prouver ». « Obtenir le message à signer » affiche le message D13 (chaîne 20261, registre du manifeste, demande, compte, empreinte du dossier, nonce, expiration à 15 minutes). Le message est signé hors du navigateur (EIP-191, clé du compte de test), la signature collée est acceptée : « Contrôle du compte : Prouvé ».
2. **Coordinateur, demande prouvée.** Le détail affiche « Prouvé ». « Approuver » sans cocher les justificatifs est bloqué à l'écran. Avec identifiant `org-demo`, motif et case cochée : statut « Approbation en cours », `org_id` tiré, transaction « Résultat inconnu · tentative 1 » (service blockchain sans registre). « Actualiser l'état de la transaction » garde la tentative 1, sans nouvelle soumission. Le journal montre `submitted`, `account_proof_verified` et `approval_started` (avec `org_id` et `operation_id`) ([capture](navigateur-approbation-en-cours.jpg)). Le filtre « Approbation en cours » liste la demande. Côté demandeur, le suivi renvoie `approving`. **L'entreprise n'est pas activée sans registre (critère 2).**
3. **Coordinateur, demande sans preuve.** L'écran prévient que la preuve manque. L'approbation forcée est refusée par le service : « Preuve de contrôle du compte de publication absente ». Le refus avec motif passe : statut « Refusée », décision et motif visibles, journal `rejected` ([capture](navigateur-refus-motive.jpg)). Côté demandeur : `rejected`, sans le motif.
4. Déconnexion.

Défaut trouvé et corrigé pendant le parcours : après une décision, la demande restait dans la liste filtrée jusqu'au changement de filtre. Elle en sort désormais si son statut change (tests web et compilation relancés : 13 réussis).

## Compose

`blockchain-org-d` (même image que A et B, seul appelant admis : `admin`) rejoint le réseau `org-d`, conformément au cahier des charges (un service blockchain par organisation, D compris). `admin-org-d` reçoit `BLOCKCHAIN_URL=http://blockchain-org-d:8003` ; sa clé publique d'appelant passe par le volume `admin-org-d-caller-pub`. Le registre et le compte de gouvernance se configurent dans `config/org-d.env` (hors dépôt). Les services A et B ne changent pas.

## Limites

- La preuve de contrôle et la lecture du registre demandent `CHAIN_RPC_URL` et `CHAIN_MANIFEST_FILE` sur `admin-org-d` (dans `config/org-d.env`, hors dépôt). Sans eux, le message à signer répond 503.
- Pas de démonstration sur le réseau Besu réel : elle demande le réseau `infra/besu`, un déploiement du socle et le compte de gouvernance hors dépôt. Le comportement de la chaîne est simulé dans les tests ; l'adaptateur `register_org` lui-même a été vérifié sur Besu en US-013.
- La signature EIP-191 se fait hors du navigateur (outil de l'entreprise) ; l'écran n'en génère pas.
- La projection `approved_admission(org_id)` n'est pas raccordée à l'annuaire US-020 et ne contient pas la clé publique de passerelle : ticket lié avec Sayf et Hiba.
- La liste des demandes ne relance pas le suivi des transactions ; l'ouverture du détail le fait.

## Captures reutilisables pour le rapport

[Galerie des captures, legendes et provenance](captures.md). Voir aussi le [catalogue general](../README.md). Les limites de verification de cette recette restent applicables.
