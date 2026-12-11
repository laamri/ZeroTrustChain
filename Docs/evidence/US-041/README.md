# US-041 (SCRUM-57) — Consulter la chronologie d'une publication

## Livré
### Service blockchain
- `GET /api/v1/chain/proofs/{publication_id}/timeline` (`getPublicationTimeline`, rôles reader, contributor, org_admin), `app/ledger/timeline.py` (`TimelineReader`, lecture seule).
- **Entrées confirmées** lues dans l'index des événements (US-027), dans l'ordre des blocs : versions publiées (V1 → V2), changements de destinataires, évaluations (US-043), retrait. Chaque entrée porte sa transaction (hash, bloc, index de log, date du bloc).
- **Filtrage selon les droits courants** relus dans le registre (jamais selon la requête) : la liste des destinataires n'est donnée qu'au producteur ; empreinte du chiffré et détail des évaluations au producteur et aux destinataires courants de la version ; les autres ne voient que la structure.
- **Opérations en cours** (tâches de transaction de l'instance) présentées à part : en attente, confirmée mais pas encore indexée, rejetée, échec. Jamais comptées comme confirmées.
- État de l'index (retard en blocs, dégradé) renvoyé avec la chronologie. Index ou registre illisible → 503 `CHAIN_UNREACHABLE` (jamais une chronologie vide trompeuse) ; référence inconnue → 404.
- Contrat OpenAPI, matrice des rôles (62 opérations) et propriétaires d'API mis à jour.

### Web — page « Chronologie » (`#/chronologie`, section Confiance)
- Recherche par identifiant de publication ; lien partageable `#/chronologie?p=0x…` (valeur invalide ignorée, jamais envoyée).
- Frise des entrées confirmées (couleur par type), carte « Publication » (statut courant, producteur, niveau d'accès expliqué), carte « Opérations en cours », avertissement si l'index est en retard ou dégradé.
- Lien « Voir la chronologie » depuis la fiche du catalogue.
- Module pur `src/timeline.js` : aucun champ masqué par le service n'est remplacé par une valeur inventée.

## Tests
| Suite | Résultat |
|---|---|
| blockchain | 201 passed (11 dans `tests/test_timeline.py` : ordre V1/V2/retrait, changement de destinataires, filtrage destinataire / sans droit, droits illisibles, index en retard / dégradé / illisible, référence inconnue, route, rattachement des tâches) |
| gateway | 110 passed |
| web | 90/90 (7 nouveaux dans `tests/timeline.test.mjs`), build OK |
| contrats | validate.py 108/108 |

Vérification visuelle avec des réponses factices (serveur Vite non versionné) : frise producteur V1 → évaluation → destinataires → V2 → retrait, opération en attente d'indexation, aucune erreur console.

## Limites
- Tests unitaires avec nœud et index simulés ; à rejouer sur le réseau Besu local.
- Les opérations en cours ne concernent que l'instance de l'organisation appelante (les tâches des autres organisations ne sont pas visibles, par conception).
