# Matrice des rôles — CTI-SHARE v1

Version **1.0.0**, générée par `python tools/contracts/gen_role_matrix.py` depuis les `x-roles` des contrats OpenAPI. Ne pas éditer : modifier le contrat puis régénérer. Le fichier lu par le code est [role-matrix.v1.json](role-matrix.v1.json).

Règles : refus par défaut (route absente, absence de session, rôle inconnu) ; organisation et rôle viennent uniquement de la session validée ou du jeton de service, jamais d'un identifiant envoyé par le client. Le rôle « analyste » des tickets correspond à `contributor`.

| Service | Méthode | Route | coordinateur | admin-org | analyste (contributor) | lecteur | Autres principaux |
|---|---|---|---|---|---|---|---|
| admin | GET | `/api/v1/admin/membership-requests` | ✅ | — | — | — |  |
| admin | POST | `/api/v1/admin/membership-requests` | — | — | — | — | anonymous |
| admin | GET | `/api/v1/admin/membership-requests/{request_id}` | ✅ | — | — | — |  |
| admin | PATCH | `/api/v1/admin/membership-requests/{request_id}` | ✅ | — | — | — |  |
| admin | POST | `/api/v1/admin/membership-requests/{request_id}/account-challenge` | — | — | — | — | anonymous |
| admin | POST | `/api/v1/admin/membership-requests/{request_id}/account-proof` | — | — | — | — | anonymous |
| admin | GET | `/api/v1/admin/membership-requests/{request_id}/status` | — | — | — | — | anonymous |
| admin | PATCH | `/api/v1/admin/organizations/{org_id}/status` | ✅ | — | — | — |  |
| admin | GET | `/api/v1/directory/organizations` | — | — | — | — | org:member |
| admin | GET | `/api/v1/directory/organizations/{org_id}` | — | — | — | — | org:member |
| blockchain | GET | `/api/v1/chain/blocks` | — | ✅ | ✅ | ✅ |  |
| blockchain | GET | `/api/v1/chain/network` | — | ✅ | ✅ | ✅ |  |
| blockchain | GET | `/api/v1/chain/operations/status` | ✅ | ✅ | — | — |  |
| blockchain | GET | `/api/v1/chain/operations/traces/{trace_id}` | ✅ | ✅ | — | — |  |
| blockchain | GET | `/api/v1/chain/organizations/{org_id}` | — | ✅ | ✅ | ✅ | service:* |
| blockchain | GET | `/api/v1/chain/proofs/{publication_id}/history` | — | ✅ | ✅ | ✅ | service:sharing |
| blockchain | GET | `/api/v1/chain/proofs/{publication_id}/timeline` | — | ✅ | ✅ | ✅ |  |
| blockchain | GET | `/api/v1/chain/proofs/{publication_id}/versions/{version}` | — | ✅ | ✅ | ✅ | service:sharing |
| blockchain | GET | `/api/v1/chain/proofs/{publication_id}/versions/{version}/assessments` | — | ✅ | ✅ | ✅ | service:sharing |
| blockchain | GET | `/internal/chain/health` | — | — | — | — | service:* |
| blockchain | GET | `/internal/chain/index/publications` | — | — | — | — | service:sharing |
| blockchain | POST | `/internal/chain/transactions` | — | — | — | — | service:sharing, service:admin |
| blockchain | GET | `/internal/chain/transactions/{operation_id}` | — | — | — | — | service:sharing, service:admin |
| cti | GET | `/api/v1/cti/attack-techniques` | — | ✅ | ✅ | ✅ |  |
| cti | GET | `/api/v1/cti/events` | — | ✅ | ✅ | ✅ |  |
| cti | POST | `/api/v1/cti/events` | — | ✅ | ✅ | — |  |
| cti | GET | `/api/v1/cti/events/{event_uuid}` | — | ✅ | ✅ | ✅ |  |
| cti | POST | `/api/v1/cti/events/{event_uuid}/enrichments` | — | ✅ | ✅ | — |  |
| cti | GET | `/api/v1/cti/misp/config` | — | ✅ | — | — |  |
| cti | PUT | `/api/v1/cti/misp/config` | — | ✅ | — | — |  |
| cti | POST | `/api/v1/cti/misp/diagnostic` | — | ✅ | — | — |  |
| cti | GET | `/api/v1/cti/operations/status` | — | ✅ | — | — |  |
| cti | GET | `/api/v1/cti/operations/traces/{trace_id}` | — | ✅ | — | — |  |
| cti | POST | `/internal/cti/filtered-events` | — | — | — | — | service:sharing |
| cti | GET | `/internal/cti/health` | — | — | — | — | service:* |
| cti | POST | `/internal/cti/misp-imports` | — | — | — | — | service:sharing |
| gateway | POST | `/api/v1/auth/activations` | — | — | — | — | anonymous |
| gateway | GET | `/api/v1/auth/audit` | — | ✅ | — | — |  |
| gateway | POST | `/api/v1/auth/login` | — | — | — | — | anonymous |
| gateway | POST | `/api/v1/auth/logout` | ✅ | ✅ | ✅ | ✅ |  |
| gateway | GET | `/api/v1/auth/session` | ✅ | ✅ | ✅ | ✅ |  |
| gateway | GET | `/api/v1/auth/users` | — | ✅ | — | — |  |
| gateway | POST | `/api/v1/auth/users` | — | ✅ | — | — |  |
| gateway | PATCH | `/api/v1/auth/users/{user_id}` | — | ✅ | — | — |  |
| gateway | POST | `/api/v1/auth/users/{user_id}/invitation` | — | ✅ | — | — |  |
| gateway | GET | `/internal/gateway/health` | — | — | — | — | service:* |
| sharing | GET | `/api/v1/sharing/assessments` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/assessments` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/assessments/{operation_id}` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/assessments/{operation_id}/justification` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/catalog` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/catalog/{publication_id}/versions/{version}` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/directory` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/directory/encryption-key` | — | ✅ | — | — |  |
| sharing | POST | `/api/v1/sharing/directory/encryption-key` | — | ✅ | — | — |  |
| sharing | GET | `/api/v1/sharing/directory/organizations/{org_id}/encryption-keys/{kid}` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/drafts` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/drafts/{draft_id}` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/drafts/{draft_id}/preview` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/drafts/{draft_id}/publish` | — | ✅ | ✅ | — |  |
| sharing | POST | `/api/v1/sharing/drafts/{draft_id}/retry` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/encryption-key` | — | ✅ | — | — |  |
| sharing | POST | `/api/v1/sharing/encryption-key` | — | ✅ | — | — |  |
| sharing | GET | `/api/v1/sharing/operations/status` | — | ✅ | — | — |  |
| sharing | GET | `/api/v1/sharing/operations/traces/{trace_id}` | — | ✅ | — | — |  |
| sharing | GET | `/api/v1/sharing/publications/{publication_id}/versions/{version}/assessments` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/publications/{publication_id}/versions/{version}/assessments/{assessor_org_id}/justification` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/publications/{publication_id}/versions/{version}/correction` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/publications/{publication_id}/versions/{version}/recipients` | — | ✅ | ✅ | ✅ |  |
| sharing | PUT | `/api/v1/sharing/publications/{publication_id}/versions/{version}/recipients` | — | ✅ | ✅ | — |  |
| sharing | POST | `/api/v1/sharing/publications/{publication_id}/versions/{version}/withdraw` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/publications/{publication_id}/withdrawal` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/receptions` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/receptions` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/receptions/{import_id}` | — | ✅ | ✅ | ✅ |  |
| sharing | GET | `/api/v1/sharing/receptions/{import_id}/comparison` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/receptions/{import_id}/import` | — | ✅ | ✅ | — |  |
| sharing | GET | `/api/v1/sharing/receptions/{import_id}/preview` | — | ✅ | ✅ | ✅ |  |
| sharing | POST | `/api/v1/sharing/receptions/{import_id}/retry` | — | ✅ | ✅ | — |  |
| sharing | GET | `/exchange/v1/assessments/{publication_id}/versions/{version}/key-envelope` | — | — | — | — | org:recipient |
| sharing | GET | `/exchange/v1/assessments/{publication_id}/versions/{version}/package` | — | — | — | — | org:recipient |
| sharing | GET | `/exchange/v1/publications/{publication_id}/versions/{version}/key-envelope` | — | — | — | — | org:recipient |
| sharing | GET | `/exchange/v1/publications/{publication_id}/versions/{version}/package` | — | — | — | — | org:recipient |
| sharing | GET | `/internal/sharing/health` | — | — | — | — | service:* |
