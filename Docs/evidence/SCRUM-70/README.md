# SCRUM-70 — routes de santé dans les contrats

Écart d'origine : `GET /internal/sharing/health` et `GET /internal/chain/health` étaient implémentées
mais absentes des contrats OpenAPI et de [api-owners.md](../../contracts/v1/api-owners.md)
(voir [l'audit du 2026-12-03](../../tracking/done-stories-audit-2026-12-03.md)).

## Changements (contrats et outillage uniquement, aucun code de service)

- `sharingHealth` ([sharing.openapi.yaml](../../contracts/v1/openapi/sharing.openapi.yaml)) et `chainHealth`
  ([blockchain.openapi.yaml](../../contracts/v1/openapi/blockchain.openapi.yaml)) : `x-roles: [service:*]`, modèle `ctiHealth`.
- Corps commun `ServiceHealth` `{service, status, organization}` dans
  [common.schema.json](../../contracts/v1/schemas/common.schema.json), utilisé par les 4 routes de santé
  (cti et gateway alignés ; la passerelle avait déjà le même corps en ligne).
- `security: []` sur les routes de santé, comme `gatewayHealth` : les contrôles de santé Docker et les routes
  `/status/...` de nginx les appellent sans jeton, et `ztc_auth` les sert avant la matrice (`public_paths`).
- api-owners.md : table des préfixes (dont `/internal/sharing`, `/internal/chain`) et les deux lignes de route.
- Matrice des rôles régénérée (36 opérations).
- `validate.py` section 4 : api-owners.md comparé aux contrats (routes, propriétaire, fichier, rôles, préfixes)
  et contrôle des routes de santé, avec cas de refus.

## Critères

| Critère | Statut | Preuve |
|---|---|---|
| `validate.py` réussit | **réel** | 108/108 contrôles ; refus détectés : route retirée, mauvais propriétaire, préfixe retiré, 20 corps invalides (organisation absente, statut ≠ ok, champ en trop, organisation mal formée, autre service) |
| Les 3 routes correspondent aux contrats | **réel** | stack Docker de test (projet `ztc-scrum70-hc`, port 8080 non publié) : les 6 réponses `/status/{org-a,org-b}/{cti,sharing,blockchain}` validées contre le schéma de réponse du contrat, organisation correcte |
| Contrôles de santé Docker toujours fonctionnels | **réel** | 7 conteneurs `healthy` (cti, sharing, blockchain ×2 organisations, nginx) |
| Refus hors santé | **réel** | `GET /internal/chain/transactions/{id}` sans jeton → 401 ; `POST /internal/chain/health` → 404 |
| CI locale | **réel** | `scripts/ci.py` avec `COMPOSE_PROJECT_NAME=ztc-scrum70-ci` : toutes les étapes réussies |
