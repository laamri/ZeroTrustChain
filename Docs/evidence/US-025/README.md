# US-025 (SCRUM-34) — Consulter une preuve et ses droits depuis le registre de référence

## Livré
- `services/blockchain/app/ledger/reads.py` (`RegistryReader`) et trois routes du contrat (déjà dans `blockchain.openapi.yaml`, `api-owners.md` et la matrice des rôles) :
  - `GET /api/v1/chain/proofs/{publication_id}/versions/{version}` (`getProof` : reader, contributor, org_admin, service:sharing) : auteur, compte, empreinte, version, précédente, statut, **droits courants**, `recorded_at`, transaction `tx` (hash, bloc, date du bloc) et `withdrawn_tx` si retirée. Conforme à `publication.schema.json`.
  - `GET /api/v1/chain/proofs/{publication_id}/history` (`getHistory`) : toutes les versions ; `assessments` vide jusqu'à US-043.
  - `GET /api/v1/chain/organizations/{org_id}` (`getOrgStatus`) : statut courant (`active` / `suspended`) et compte.
- Contrat : réponse `503` ajoutée à `getHistory` (lecture du registre impossible).

## Règles d'échec fermé
| Situation | Réponse |
|---|---|
| Publication ou version inconnue (`PublicationNotFound`, `PublicationVersionNotFound`, statut `Unknown`) | 404 `NOT_FOUND` |
| Transaction soumise mais pas minée | 404 : rien n'existe dans l'état du registre, jamais présentée comme preuve |
| Nœud injoignable, autre chaîne, contrat simulé, manifeste absent, journal illisible, réponse incohérente, autre revert | 503 `CHAIN_UNREACHABLE`, message sans URL ni détail réseau |
| État présent mais journal de transaction introuvable | 503 (pas de preuve sans transaction) |
| Retrait sans transaction de retrait retrouvée | 503 (pas de faux retrait) |
| Entrée invalide | 422, avant toute lecture |

## Tests (`services/blockchain/tests/test_reads.py`, 30 tests, registre simulé)
- CA1 : `test_preuve_confirmee_relue_avec_les_valeurs_exactes` (valeurs exactes + validation `publication.schema.json` quand le dépôt est présent ; journaux lus depuis le bloc de déploiement du manifeste), versions successives, historique, retrait.
- CA2 : absente, version absente, transaction en attente, état sans journal.
- CA3 : erreur RPC (preuve, historique, statut), journal illisible, retrait sans transaction, réponse incohérente, revert inattendu, contrat simulé, mauvaise chaîne.
- CA4 : statut d'une organisation suspendue visible ; API sans clé ni contenu (`test_api_preuve_pour_un_lecteur_sans_secret`) ; 401 sans jeton ; 422 avant lecture.
- Service blockchain complet dans son image : 106 tests réussis.

## Vérification sur la pile locale
- `blockchain-org-a` reconstruit : les trois routes répondent **503 `CHAIN_UNREACHABLE`** car le registre (RPC + manifeste) n'est pas configuré pour org A sur la pile de développement.
- Via le front (port 5173), ces 503 apparaissent en **500** : comportement préexistant du proxy nginx du frontend (502/503/504 → 500), hors périmètre, déjà relevé dans l'audit du backlog.

## Limites
- Pas de test contre Besu réel ce soir : le service de org A n'a pas de manifeste de déploiement monté. À vérifier avec `scripts/e2e_ledger.py` une fois `PublicationRegistry` déployé (US-012, branche non fusionnée de hiba).
- Pas d'indexation (US-027) : chaque lecture interroge le nœud.
