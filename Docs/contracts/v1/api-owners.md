# Matrice des propriétaires d'API — CTI-SHARE v1

Règle : chaque route appartient à **un seul** service ; chaque préfixe (`/api/v1/<svc>`, `/internal/<svc>`, `/exchange/v1`) aussi. Contrôlé automatiquement par `make contracts-check` (section 4 du rapport).

## Services et données propres

| Service | Possède (objets / données) | Seul autorisé à | Référent |
|---|---|---|---|
| **gateway** | utilisateurs, sessions, rôles locaux | émettre les jetons de service (aud, org_id, user_id, role) | à affecter |
| **cti** | lien événement local ↔ publication, écritures MISP | appeler MISP (clé API MISP) | à affecter |
| **sharing** | `draft`, `package` (fichiers CTI1 + enveloppes), `import` (réception), clé privée de chiffrement, clé de signature de requêtes | chiffrer/déchiffrer, servir `/exchange/v1` | à affecter |
| **blockchain** | index local reconstruisible des événements du registre, tâches de transaction | signer une transaction avec le compte de l'organisation | à affecter |
| **admin** (coordinateur) | demandes d'adhésion (données personnelles), annuaire des clés publiques | proposer `register_org` / `suspend_org` | à affecter |

Un service ne lit jamais la base d'un autre : il passe par son API.

## Préfixes

| Préfixe | Propriétaire | Contrat |
|---|---|---|
| `/api/v1/admin`, `/api/v1/directory` | **admin** | admin.openapi.yaml |
| `/api/v1/chain`, `/internal/chain` | **blockchain** | blockchain.openapi.yaml |
| `/api/v1/cti`, `/internal/cti` | **cti** | cti.openapi.yaml |
| `/api/v1/sharing`, `/internal/sharing` | **sharing** | sharing.openapi.yaml |
| `/exchange/v1` | **sharing** | exchange.openapi.yaml |
| `/api/v1/auth`, `/internal/gateway` | **gateway** | gateway.openapi.yaml |

Routes de santé : `GET /internal/{gateway,cti,sharing,chain}/health` renvoient toutes le corps commun `ServiceHealth` (`{service, status, organization}`, [common.schema.json](schemas/common.schema.json)). Elles sont servies sans jeton (`security: []`) aux contrôles de santé Docker et aux routes d'état de la passerelle, sur le réseau privé de l'organisation uniquement.

## Routes

| Route | Propriétaire | Contrat | Rôles (`x-roles`) | Exposition |
|---|---|---|---|---|
| `GET /api/v1/cti/operations/status` | **cti** | cti.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/cti/operations/traces/{trace_id}` | **cti** | cti.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/operations/status` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/operations/traces/{trace_id}` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/chain/operations/status` | **blockchain** | blockchain.openapi.yaml | org_admin, coordinator | navigateur via passerelle |
| `GET /api/v1/chain/operations/traces/{trace_id}` | **blockchain** | blockchain.openapi.yaml | org_admin, coordinator | navigateur via passerelle |
| `POST /api/v1/admin/membership-requests` | **admin** | admin.openapi.yaml | anonymous | coordinateur |
| `GET /api/v1/admin/membership-requests` | **admin** | admin.openapi.yaml | coordinator | coordinateur |
| `GET /api/v1/admin/membership-requests/{request_id}` | **admin** | admin.openapi.yaml | coordinator | coordinateur |
| `PATCH /api/v1/admin/membership-requests/{request_id}` | **admin** | admin.openapi.yaml | coordinator | coordinateur |
| `GET /api/v1/admin/membership-requests/{request_id}/status` | **admin** | admin.openapi.yaml | anonymous | coordinateur |
| `POST /api/v1/admin/membership-requests/{request_id}/account-challenge` | **admin** | admin.openapi.yaml | anonymous | coordinateur (jeton de suivi) |
| `POST /api/v1/admin/membership-requests/{request_id}/account-proof` | **admin** | admin.openapi.yaml | anonymous | coordinateur (jeton de suivi) |
| `PATCH /api/v1/admin/organizations/{org_id}/status` | **admin** | admin.openapi.yaml | coordinator | coordinateur |
| `GET /api/v1/directory/organizations` | **admin** | admin.openapi.yaml | org:member | coordinateur |
| `GET /api/v1/directory/organizations/{org_id}` | **admin** | admin.openapi.yaml | org:member | coordinateur |
| `GET /api/v1/chain/proofs/{publication_id}/versions/{version}` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin, service:sharing | navigateur via passerelle |
| `GET /api/v1/chain/proofs/{publication_id}/history` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin, service:sharing | navigateur et service de partage |
| `GET /api/v1/chain/proofs/{publication_id}/versions/{version}/assessments` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin, service:sharing | navigateur et service de partage |
| `GET /api/v1/chain/proofs/{publication_id}/timeline` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/chain/organizations/{org_id}` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin, service:* | navigateur via passerelle |
| `GET /api/v1/chain/network` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle (US-062) |
| `GET /api/v1/chain/blocks` | **blockchain** | blockchain.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle (US-062) |
| `POST /internal/chain/transactions` | **blockchain** | blockchain.openapi.yaml | service:sharing, service:admin | interne |
| `GET /internal/chain/transactions/{operation_id}` | **blockchain** | blockchain.openapi.yaml | service:sharing, service:admin | interne |
| `GET /internal/chain/index/publications` | **blockchain** | blockchain.openapi.yaml | service:sharing | interne (US-030) |
| `GET /internal/chain/health` | **blockchain** | blockchain.openapi.yaml | service:* | interne |
| `GET /api/v1/cti/events` | **cti** | cti.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/cti/events` | **cti** | cti.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/cti/events/{event_uuid}` | **cti** | cti.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/cti/events/{event_uuid}/enrichments` | **cti** | cti.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/cti/attack-techniques` | **cti** | cti.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /internal/cti/filtered-events` | **cti** | cti.openapi.yaml | service:sharing | interne |
| `POST /internal/cti/misp-imports` | **cti** | cti.openapi.yaml | service:sharing | interne |
| `GET /api/v1/cti/misp/config` | **cti** | cti.openapi.yaml | org_admin | navigateur via passerelle (configuration non secrète) |
| `PUT /api/v1/cti/misp/config` | **cti** | cti.openapi.yaml | org_admin | navigateur via passerelle (URL + référence de secret) |
| `POST /api/v1/cti/misp/diagnostic` | **cti** | cti.openapi.yaml | org_admin | navigateur via passerelle (diagnostic assaini) |
| `GET /internal/cti/health` | **cti** | cti.openapi.yaml | service:* | interne |
| `GET /exchange/v1/publications/{publication_id}/versions/{version}/package` | **sharing** | exchange.openapi.yaml | org:recipient | inter-org |
| `GET /exchange/v1/assessments/{publication_id}/versions/{version}/package` | **sharing** | exchange.openapi.yaml | org:recipient | inter-org |
| `GET /exchange/v1/assessments/{publication_id}/versions/{version}/key-envelope` | **sharing** | exchange.openapi.yaml | org:recipient | inter-org |
| `GET /exchange/v1/publications/{publication_id}/versions/{version}/key-envelope` | **sharing** | exchange.openapi.yaml | org:recipient | inter-org |
| `POST /api/v1/auth/login` | **gateway** | gateway.openapi.yaml | anonymous | navigateur |
| `POST /api/v1/auth/logout` | **gateway** | gateway.openapi.yaml | reader, contributor, org_admin, coordinator | navigateur |
| `GET /api/v1/auth/session` | **gateway** | gateway.openapi.yaml | reader, contributor, org_admin, coordinator | navigateur |
| `GET /api/v1/auth/audit` | **gateway** | gateway.openapi.yaml | org_admin | navigateur (journal local) |
| `POST /api/v1/auth/users` | **gateway** | gateway.openapi.yaml | org_admin | navigateur |
| `PATCH /api/v1/auth/users/{user_id}` | **gateway** | gateway.openapi.yaml | org_admin | navigateur |
| `GET /api/v1/auth/users` | **gateway** | gateway.openapi.yaml | org_admin | navigateur |
| `POST /api/v1/auth/users/{user_id}/invitation` | **gateway** | gateway.openapi.yaml | org_admin | navigateur (lien remis localement) |
| `POST /api/v1/auth/activations` | **gateway** | gateway.openapi.yaml | anonymous | navigateur (jeton d'invitation) |
| `GET /internal/gateway/health` | **gateway** | gateway.openapi.yaml | service:* | interne |
| `POST /api/v1/sharing/drafts` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/correction` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/drafts/{draft_id}` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/drafts/{draft_id}/preview` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/drafts/{draft_id}/publish` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/drafts/{draft_id}/retry` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/publications/{publication_id}/versions/{version}/withdraw` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/publications/{publication_id}/withdrawal` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/recipients` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `PUT /api/v1/sharing/publications/{publication_id}/versions/{version}/recipients` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/catalog` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/catalog/{publication_id}/versions/{version}` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/receptions` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/receptions/{import_id}` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/receptions/{import_id}/preview` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/receptions/{import_id}/comparison` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/receptions/{import_id}/import` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/assessments` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/assessments` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/publications/{publication_id}/versions/{version}/assessments/{assessor_org_id}/justification` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/assessments` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/assessments/{operation_id}` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/assessments/{operation_id}/justification` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/directory` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/encryption-key` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/encryption-key` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/directory/encryption-key` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/directory/encryption-key` | **sharing** | sharing.openapi.yaml | org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/directory/organizations/{org_id}/encryption-keys/{kid}` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `GET /api/v1/sharing/receptions` | **sharing** | sharing.openapi.yaml | reader, contributor, org_admin | navigateur via passerelle |
| `POST /api/v1/sharing/receptions/{import_id}/retry` | **sharing** | sharing.openapi.yaml | contributor, org_admin | navigateur via passerelle |
| `GET /internal/sharing/health` | **sharing** | sharing.openapi.yaml | service:* | interne |

La même information est générée en [role-matrix.v1.json](role-matrix.v1.json) (lue par le code) et [role-matrix.md](role-matrix.md) ; `make contracts-check` refuse tout écart avec les contrats OpenAPI.

`service:x` = appel interne autorisé depuis le service x ; `org:recipient` = organisation destinataire vérifiée dans le registre ; `org:member` = organisation active.
