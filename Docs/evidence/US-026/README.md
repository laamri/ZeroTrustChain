# US-026 — Publier un brouillon jusqu'à confirmation de sa preuve (SCRUM-35)

Date : 2026-12-10 · branche `SCRUM-35-us-026-publication`.

Relie les briques déjà livrées sans les réécrire : brouillon figé (US-021), paquet CTI1 (US-022), enveloppes (US-023), stockage privé (US-024), commande `publish` du service blockchain sur le vrai `PublicationRegistry` (US-013, PR #34).

## Ce qui est livré

| Élément | Où |
|---|---|
| `POST /api/v1/sharing/drafts/{draft_id}/publish` (`publishDraft`, déjà au contrat v1, 202) | `services/sharing/app/main.py` |
| Flux de publication et suivi des états | `services/sharing/app/publications.py` (`Publisher`) |
| Client du service blockchain (jeton d'appelant `service:sharing`) | `publications.py` `HttpLedger` ; clé d'appelant partagée avec le client CTI (`cti_client.sharing_caller_issuer`) |
| Tâche durable : clé d'idempotence, `operation_id` de la transaction, transitions atomiques | `services/sharing/app/drafts.py` (`claim_publication`, `advance`, colonnes `publish_operation_id`, `ledger_operation_id`, migration des bases existantes) |
| Suivi à la lecture d'une tâche `submitted` | `GET …/drafts/{draft_id}` (`Publisher.refresh`) ; en-tête `X-Correlation-Id` |
| Écran de suivi (bouton Publier, étapes, empreinte, transaction, raison d'échec) | `web/src/publication.js`, `PublicationPanel` dans `web/src/main.jsx` |
| Câblage Compose | `CHAIN_URL` pour `sharing-org-a/b` ; `blockchain-org-a/b` lisent `sharing.pub` (`CALLER_PUBLIC_KEY_DIR`) |
| Contrat | description de `publishDraft` (une publication logique par brouillon) ; matrice des rôles inchangée (52 opérations) ; `validate.py` 108/108 |

## États

`draft → prepared → submitted → confirmed → available`, `unavailable` (preuve confirmée, paquet absent), `failed` (code du contrat, message assaini, `at_state`). Chaque document renvoyé est validé par `draft.schema.json`.

- **prepared** seulement après chiffrement, enveloppes et stockage atomique réussis ; les clés des destinataires sont revérifiées et doivent garder l'empreinte figée dans le brouillon ; la clé publique de l'organisation productrice doit être publiée (US-020).
- **submitted** dès que le service blockchain rend le hash de transaction ; l'`operation_id` est enregistré avant l'envoi, une relecture suit donc toujours la même transaction.
- **available** seulement après le reçu confirmé **et** un paquet présent, à l'empreinte recalculée, marqué `confirmed` dans le stockage. Avant, le paquet reste `stored` et aucune route ne le sert.

## Critères d'acceptation

| Critère | Preuve (`services/sharing/tests/test_publications.py`) |
|---|---|
| 1. A pour B → fichier, preuve et statut disponible cohérents | `test_publication_a_pour_b_aboutit_a_un_paquet_une_preuve_et_disponible` : commande `publish` = empreinte du paquet stocké, paquet `confirmed`, B et A ouvrent leur enveloppe et retrouvent l'instantané, aucune enveloppe pour E ; `test_version_suivante_soumise_avec_la_version_precedente` |
| 2. Double validation → même publication logique, pas de nouvelle V1 | `test_double_validation_renvoie_la_meme_publication` (même clé et autre clé : une seule transaction, une seule version stockée) ; `test_cle_deja_utilisee_pour_un_autre_brouillon` (409) |
| 3. Échec de chiffrement, de stockage ou revert → aucun succès affiché | `test_echec_de_chiffrement`, `test_echec_de_stockage`, `test_revert_ne_produit_aucun_succes`, `test_transaction_refusee_avant_envoi_supprime_le_paquet`, `test_cle_du_producteur_non_publiee`, `test_cle_du_destinataire_changee_depuis_le_brouillon`, `test_annuaire_injoignable`, `test_service_blockchain_injoignable_conserve_le_paquet`, `test_service_blockchain_jamais_atteint`, `test_registre_non_configure` ; côté écran : `web/tests/publication.test.mjs` (`isSuccess` faux hors `available`) |
| 4. Détail : état et raison assainie ; contenu non servi avant confirmation | `failed()` vérifie le schéma et l'absence d'IOC dans la raison ; `test_suivi_par_lecture_quand_la_confirmation_arrive_plus_tard` (paquet `stored` tant que non confirmé) ; `test_preuve_confirmee_mais_paquet_absent` (`unavailable`) ; `test_envoi_incertain_reste_soumis` ; `test_aucune_route_ne_sert_les_paquets` (aucune route de fichier) |

Accès : `test_lecteur_ne_peut_pas_publier` (403), `test_cle_d_idempotence_obligatoire`, `test_brouillon_inconnu`. Client blockchain : jeton `aud=ztc:blockchain`, `role=service:sharing`, refus 4xx / indisponibilité 5xx, 429 et réponses illisibles.

## Tests exécutés (2026-12-10, venv local, hors Docker)

| Suite | Résultat |
|---|---|
| sharing (`pytest`) | 312 passed, 1 skipped (31 nouveaux) |
| gateway (relais) | 21 passed |
| web (`npm test`) | 54 passed (5 nouveaux) ; `npm run build` OK |
| contrats (`validate.py`) | 108/108 ; `tests/contracts`, `tests/directory_contract`, `tests/infra`, `tests/secrets`, `tests/cti` OK |

## Limites (honnêtes)

- **Aucun essai de bout en bout** : registre, annuaire et CTI simulés dans les tests ; le chiffrement, les enveloppes et le stockage sont les vrais modules. Besu, MISP et un coordinateur réel n'étaient pas disponibles. La commande `publish` elle-même est couverte par l'e2e Besu de US-013 (`Docs/evidence/US-013`).
- **Confirmation** : « confirmé » = reçu de transaction confirmé rendu par le service blockchain (US-013) ; la preuve n'est pas relue via `getProof` (US-025) avant `available`.
- **Hors périmètre (ticket)** : reprise automatique après arrêt du service (une tâche `submitted` avance néanmoins à la lecture ; une tâche `prepared` interrompue reste `prepared`) ; nouvelle tentative d'un brouillon `failed` (préparer un nouveau brouillon).
- **Exécution** : le flux tourne dans un thread du processus du service (pas de file de tâches) ; adapté au service mono-processus actuel.

## Vérifier localement

```
cd services/sharing && python -m pytest -q tests/test_publications.py
cd web && npm test && npm run build
python tools/contracts/validate.py
```
