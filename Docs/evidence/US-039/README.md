# US-039 (SCRUM-51) — Retirer une publication tout en conservant sa trace

## Livré
### Service de partage
- `POST /api/v1/sharing/publications/{publication_id}/versions/{version}/withdraw` (`withdrawPublication`, contributor, org_admin), corps `{"reason": "…"}` (3 à 280 caractères, normalisé), en-tête `Idempotency-Key` obligatoire.
- `GET /api/v1/sharing/publications/{publication_id}/withdrawal` (`getWithdrawal`, reader, contributor, org_admin) : dernier retrait demandé par l'organisation, état relu auprès du service blockchain à chaque lecture.
- `app/withdrawals.py` :
  - **Producteur seulement** : auteur et statut relus dans le registre (jamais pris dans la requête) ; une autre organisation → 403 `ACCESS_DENIED`, aucun envoi. Le contrat vérifie de nouveau l'auteur (`requireActivePublisher` + `_requireAuthor`).
  - Transaction `withdraw` du service blockchain existant (même client que la publication, US-026) ; le service blockchain impose la dernière version (409 traduit).
  - États `pending → submitted → confirmed | reverted | failed`. **`confirmed` uniquement sur reçu confirmé** ; un retrait en attente ou reverté laisse la publication active. Issue inconnue : la tâche reste `pending` et est renvoyée avec la même clé (idempotent).
  - Même clé → même tâche ; autre corps → 409 `IDEMPOTENCY_CONFLICT` ; un seul retrait actif par publication ; nouvel essai possible après un revert ou un échec.
  - Organisation suspendue → 403 `ORG_NOT_ACTIVE` ; registre injoignable → 503 sans rien envoyer.
  - Motif conservé localement (SQLite de l'instance), jamais inscrit on-chain.
- Après confirmation, l'API d'échange (US-029) refuse toute nouvelle récupération : 410 `PACKAGE_UNAVAILABLE` (CA1, testé de bout en bout dans `test_withdrawals.py`).
- Trace conservée : preuve de publication et événement `PublicationWithdrawn` toujours lisibles (chronologie US-041, vérificateur US-062).
- Contrat OpenAPI (schéma `Withdrawal`), matrice des rôles régénérée (63 opérations), propriétaires d'API.

### Web — chronologie (`#/chronologie`)
- Panneau « Retrait de la publication » réservé au producteur : bouton, confirmation avec rappel des limites (publication entière, copies déjà importées non supprimées, trace conservée), motif obligatoire.
- Suivi de l'état (relu toutes les 3 s jusqu'à son issue) avec transaction et bloc ; seule l'issue `confirmed` affiche « Retrait confirmé » et recharge la chronologie (statut « Retirée »).
- Lien « Vérifier un paquet contre sa preuve on-chain » vers le vérificateur (complément US-041).

## Tests
| Suite | Résultat |
|---|---|
| sharing | 490 passed, 1 skipped (19 nouveaux dans `tests/test_withdrawals.py` : retrait confirmé puis récupération refusée, idempotence, autre producteur, rôles et jetons refusés, pending/reverté jamais confirmé, issue inconnue puis renvoi, refus du service blockchain, déjà retirée/inconnue, registre injoignable, motif, organisation suspendue) |
| web | 95/95 (5 nouveaux dans `tests/withdrawal.test.mjs`), build OK |
| contrats | validate.py 108/108, matrice à jour |

Vérification visuelle avec des réponses factices (serveur Vite non versionné) : formulaire, validation du motif, état « envoyée » puis « confirmé », statut « Retirée », aucune boucle de rechargement.

## Limites
- Registre et service blockchain simulés dans les tests ; à rejouer sur le réseau Besu local.
- `test_storage.py::test_ecritures_concurrentes_une_seule_gagne` est instable en local sous Windows, y compris sur develop : ticket séparé SCRUM-74.
