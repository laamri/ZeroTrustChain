# US-021 — Préparer un brouillon avec champs et destinataires choisis (SCRUM-30)

Date : 2026-12-09 · branche `SCRUM-30-us-021-brouillon` (partie de `SCRUM-39-us-034-contexte-attack`).

## Ce qui est livré

| Élément | Où |
|---|---|
| Vue partageable `cti-share/filtered-event/v1` (règles de diffusion ADR-001 D3/D4) | `services/cti/app/filtering.py`, `POST /internal/cti/filtered-events` (appelant `service:sharing` uniquement) |
| Brouillon : création idempotente, lecture, aperçu figé | `services/sharing/app/drafts.py`, `main.py` : `createDraft`, `getDraft`, `previewDraft` (nouveau) |
| Vérification des clés des destinataires (échec fermé) | `services/sharing/app/directory.py` (requête signée Ed25519 vers l'annuaire du coordinateur) |
| Entrée d'annuaire `getDirectoryEntry` (déjà au contrat, pas encore servie) | `services/admin/app/directory/service.py` `entry()`, route `GET /api/v1/directory/organizations/{org_id}` |
| Appel sharing → CTI par jeton d'appelant (US-013) | `services/sharing/app/cti_client.py`, `compose.yaml` (volumes `sharing-org-*-caller-pub`) |
| Écran « Préparer un partage » + aperçu exact | `web/src/drafts.js`, `DraftForm` / `DraftPreview` dans `web/src/main.jsx` |
| Contrat | `sharing.openapi.yaml` (`previewDraft`, réponses 200 de reprise, 502/503), `api-owners.md`, matrice des rôles régénérée |
| Code d'erreur `DISTRIBUTION_VIOLATION` (422) ajouté à `libs/ztc_auth/problems.py` | aligné sur `error.schema.json` et le README du contrat |

## Règles appliquées

- **Diffusion d'origine jamais élargie** (refus `422 DISTRIBUTION_VIOLATION`, aucun brouillon créé) : événement en
  distribution 0 (organisation seule) ou 4 (groupe de partage : membres non vérifiables), sans TLP ou TLP:RED ;
  attribut en distribution 0 ou 4 ; événement reçu d'une autre organisation sauf s'il circule déjà (distribution 2/3)
  en TLP:CLEAR/GREEN. L'indicateur « partageable » de la liste des événements suit désormais la même règle (4 exclu).
- **Seuls les attributs cochés** sont copiés (uuid, type, catégorie, valeur, to_ids, dates) ; commentaires, objets,
  étiquettes internes (workflow, etc.) et notes d'analyste `ztc:*` ne sont jamais transmis. Types hors profil refusés.
- **Destinataires** : 1 à 32, sans doublon, jamais sa propre organisation ; chacun doit avoir dans l'annuaire une
  organisation `active` et une clé RSA-OAEP-256 3072 bits en vigueur dont l'empreinte SHA-256 DER/SPKI correspond.
  Annuaire non configuré ou injoignable → refus (`/recipients/i`), jamais d'acceptation par défaut.
- **Instantané figé** : la vue filtrée est stockée (JCS) avec son empreinte ; l'aperçu ne relit jamais MISP.
- **Idempotence** : `Idempotency-Key` UUID v4 = `operation_id` ; même corps → 200 + `Idempotency-Replayed: true`,
  corps différent → 409 `IDEMPOTENCY_CONFLICT`. Identifiant de publication bytes32 aléatoire, version 1 ou suivante
  (`previous`) ; version déjà existante → 409.
- **Rôles** : création `contributor`/`org_admin`, lecture et aperçu aussi `reader` ; route CTI interne refusée aux
  utilisateurs (401/403) et aux autres appelants.

## Tests

| Suite | Résultat |
|---|---|
| CTI (`services/cti`, dont `test_filtering.py` : 24) | 245 réussis |
| sharing (`services/sharing`, dont `test_drafts.py` : 39) | 210 réussis, 1 ignoré (préexistant) |
| admin (`services/admin`, dont `test_directory_entry.py` : 7), dans l'image admin | 85 réussis ; 2 modules non chargés faute de `yaml`/`openapi_spec_validator` dans le conteneur (environnement) |
| web (`npm test`, dont `drafts.test.mjs` : 6) | 44 réussis ; `vite build` OK |
| Contrats (`tools/contracts/validate.py`) | 108/108 |

## Vérification sur la pile locale (MISP A réel)

Événement synthétique créé dans MISP A pour ce test : `a25acfe6-9d43-42fa-a0ed-a98e42da412b`
« [SYNTHETIQUE ZTC US-021] Hameconnage paie (partageable, test) », distribution 1, `tlp:green` + `workflow:*`,
attributs domain / ip-dst / url (distribution 5, un commentaire interne) et sha256 (distribution 0).

Exécuté dans le conteneur `sharing-org-a` (client CTI réel, jeton d'appelant réel, MISP A réel ; jeton passerelle de
test et annuaire simulé pour le destinataire, faute d'annuaire coordinateur raccordé sur cette pile) :

| Cas | Résultat |
|---|---|
| domain + ip-dst + url → destinataire vérifié | 201, état `draft`, v1, restrictions `tlp=green`/`misp_distribution=1`, 3 attributs, étiquettes `[tlp:green]` ; ni commentaire interne, ni `workflow`, ni `Orgc` dans l'aperçu |
| domain + sha256 (distribution 0) | 422 `DISTRIBUTION_VIOLATION`, `/selected_attribute_uuids/1` « attribut en diffusion restreinte » |
| annuaire réel non configuré | 422 `VALIDATION_FAILED`, `/recipients/0` « clé non vérifiable : annuaire des clés non configuré » |

Par la passerelle (port 8081) : `POST /api/v1/sharing/drafts` et `GET …/preview` → 401 sans session (routes relayées).

## Limites connues

- L'annuaire du coordinateur n'est pas raccordé aux organisations A/B sur la pile de développement (réseaux séparés,
  `DIRECTORY_URL`, `REQUEST_SIGNING_KID`, `REQUEST_SIGNING_KEY_FILE`, `DIRECTORY_COORDINATOR_ORG_ID`, `CHAIN_ID` à
  fournir dans `config/org-*.env`) : tant que ce n'est pas fait, tout brouillon est refusé côté destinataires.
- `getDirectoryEntry` n'inclut `exchange_endpoint` que si le dossier d'adhésion est connu (requis par le schéma ;
  à compléter avec US-025). `listDirectory` n'est pas encore servi : les destinataires se saisissent par `org_id`.
- Le recoupement on-chain est fait par l'annuaire à la lecture ; il sera refait avant chiffrement (US-023/US-026).
