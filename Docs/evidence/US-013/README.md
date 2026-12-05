# US-013 / SCRUM-23 — Soumettre une transaction signée depuis le service blockchain

**Statut : préparation, non terminée.** Branche `SCRUM-23-us-013-transactions` (depuis `SCRUM-22-us-012-deploiement`), non poussée, non fusionnée. Relecture par un autre membre à faire.

Prérequis :

- **OrganizationRegistry (SCRUM-14 / US-007)** : fusionné mais ticket encore « Revue en cours » ; utilisé tel quel, sans modification.
- **PublicationRegistry (SCRUM-21 / US-011)** : non livré. Aucun contrat inventé : le manifeste US-012 ne référence qu'un substitut de test, et l'adaptateur refuse les commandes de publication (503 `CHAIN_UNREACHABLE`, « US-011 non livré »).

## Statut par critère

| Critère | Statut | Preuve |
|---|---|---|
| CA1 — commande signée par A confirmée avec l'adresse de A comme auteur | **réel pour le compte de gouvernance D** (`register_org` confirmé, `from` = D, nœud sans compte, transaction brute signée par le service) ; **bloqué pour le compte de publication A** (aucune action on-chain signée par A sans US-011) ; signature locale de A **simulée** (test unitaire) | e2e : 3 contrôles ; `test_commande_signee_localement…`, `test_signature_du_compte_de_publication_designe_a` |
| CA2 — deux commandes concurrentes n'utilisent pas le même nonce | **réel** : 6 soumissions parallèles → nonces distincts et consécutifs, toutes confirmées ; reprise idempotente = 1 seule transaction ; **simulé** : 12 soumissions avec nonce du nœud en retard, échec d'envoi qui libère le nonce | e2e ; `test_soumissions_concurrentes…`, `test_echec_d_envoi_libere_le_nonce…` |
| CA3 — revertée ou en attente jamais présentée comme confirmée | **réel** : réponse immédiate `submitted` sans `confirmed_at` ; revert on-chain (reçu statut 0, `OrganizationAlreadyRegistered`) → `reverted` ; revert à la simulation → `failed` sans envoi ; **simulé** : attente prolongée sans reçu | e2e : 4 contrôles ; `test_transaction_en_attente…`, `test_transaction_revertee…` |
| CA4 — clé absente, mauvais chain_id ou appelant non autorisé : refus avant envoi, sans fuite | **réel** : sans clé de gouvernance → 403 ; chemin de clé absent → refus de démarrer ; `CHAIN_ID` 1337 → 503 ; manifeste d'une autre chaîne → 503 ; sans jeton / appelant inconnu / jeton falsifié → 401 ; `sharing` sur une commande de gouvernance → 403 ; nonce inchangé à chaque refus ; aucune clé dans réponses, journaux, rapport | e2e : 5 contrôles ; tests unitaires de refus et `test_cle_jamais_exposee` |

Rapport e2e : [e2e-ledger-2026-12-05.json](e2e-ledger-2026-12-05.json) — Besu QBFT 4 nœuds, chain_id 20261, **15/15 contrôles réels**, 1 critère bloqué listé à part (non compté). Scan du rapport : 0 clé privée.

L'application est lancée **en processus** (pile ASGI réelle : middleware ztc_auth, jetons d'appelant Ed25519, routes FastAPI, SQLite) contre le nœud Besu réel ; elle n'a pas été lancée dans son conteneur pour l'e2e.

## Décisions

- **Appelants authentifiés** : jetons Ed25519 par service appelant (`kid` = appelant, clé publique dans `CALLER_PUBLIC_KEY_DIR`), ajoutés à `libs/ztc_auth` ; un jeton utilisateur de la passerelle n'ouvre jamais une route `service:*`. Habilitation par action en plus des `x-roles` : gouvernance → `service:admin`, publications → `service:sharing`.
- **Compte de gouvernance réservé** : chargé seulement si `GOVERNANCE_KEY_FILE` est défini (instance du coordinateur) et vérifié contre `governance()` du registre avant chaque envoi.
- **Nonces** : un verrou par compte + suivi local, nonce = max(`pending` du nœud, suivi local) ; un échec d'envoi réinitialise le suivi local.
- **États** : `failed` quand rien n'a été envoyé ou que l'envoi est incertain ; l'état est alors relu sur la chaîne par le hash calculé localement, sans jamais conclure à `confirmed` sans reçu de statut 1.
- **Erreurs** : codes du contrat ajoutés à `ztc_auth.problems` (`IDEMPOTENCY_CONFLICT` 409, `TX_FAILED` 502, `CHAIN_UNREACHABLE` 503).

## Reste à faire

Quand **US-011 / SCRUM-21** sera livré :

- remplacer le substitut dans `contracts/deploy/core.json` par le vrai PublicationRegistry (US-012) et redéployer ;
- mapper `publish` / `withdraw` / `assess` vers ses fonctions, signer avec `TX_KEY_FILE` (compte de A) et prouver CA1 pour A sur Besu (auteur = A, `requireActivePublisher`) ;
- ajouter ses erreurs au décodage (automatique via l'ABI du manifeste).

Quand **US-007 / SCRUM-14** sera validé : relancer `scripts/e2e_ledger.py` si le contrat change (le manifeste refusera un code différent).

Ensuite : intégrer l'appel depuis `sharing` (hors périmètre : orchestration), distribuer les clés publiques des appelants et monter les fichiers de clé dans Compose, relecture par un autre membre.
