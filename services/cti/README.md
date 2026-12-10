# Service cti

Service propriétaire de la liaison entre ZeroTrustChain et le MISP local de son organisation. Le service CTI est le seul composant autorisé à appeler MISP ; la clé API reste côté serveur.

| | |
|---|---|
| Port | `8001` |
| Santé | `GET /internal/cti/health` |
| Configuration MISP | `GET/PUT /api/v1/cti/misp/config` (org_admin uniquement) |
| Diagnostic MISP | `POST /api/v1/cti/misp/diagnostic` (org_admin uniquement) |
| Préfixes réservés | `/api/v1/cti`, `/internal/cti` |
| Contrôle d'accès | `libs/ztc_auth`, jeton de la passerelle de la même organisation, refus par défaut |

## Configuration et secrets

- L'URL et la référence logique du secret sont persistées dans `DATA_DIR/misp-connection.json`, avec l'identifiant de l'organisation. Un fichier appartenant à une autre organisation est refusé.
- Le contenu de la clé API n'est jamais accepté par l'API HTTP ni écrit dans le fichier de configuration.
- La référence (`secret_ref`) est un nom de fichier simple, résolu exclusivement sous `MISP_SECRETS_DIR`. Le répertoire doit être monté en lecture seule et être propre à chaque organisation.
- Compose monte séparément `./.secrets/misp/org-a` dans CTI A et `./.secrets/misp/org-b` dans CTI B. Ces dossiers sont ignorés par Git.
- Créer le fichier `misp_api_key` contenant la clé API de l'utilisateur technique MISP dans le dossier de l'organisation correspondante. Ne jamais placer la clé dans `compose.yaml`, un fichier versionné, ni dans la configuration HTTP.
- Les URL MISP doivent utiliser HTTPS. La validation TLS est obligatoire ; pour un certificat privé, fournir `MISP_CA_BUNDLE_FILE` pointant vers le certificat CA de confiance.
- `MISP_TIMEOUT_SECONDS` accepte une valeur de 1 à 30 secondes (défaut 5).

Préparer le répertoire de l'organisation A depuis la racine du dépôt (PowerShell) :

```powershell
New-Item -ItemType Directory -Force .\.secrets\misp\org-a
```

Puis créer le fichier `\.secrets\misp\org-a\misp_api_key` localement avec la clé API, sans afficher son contenu dans le terminal ni le partager. Pour l'organisation B, utiliser exclusivement `org-b`.

Variables : `ORG_SLUG`, `ORG_ID`, `DATA_DIR`, `MISP_SECRETS_DIR`, `MISP_TIMEOUT_SECONDS`, `MISP_CA_BUNDLE_FILE`, `MISP_URL` (bootstrap facultatif), `MISP_API_KEY_SECRET_REF` (bootstrap facultatif).

## Diagnostic

Le diagnostic utilise PyMISP pour initialiser une session authentifiée. Les réponses exposent uniquement l'état, l'URL configurée et la version MISP si disponible. Les erreurs distantes sont assainies :

- `MISP_UNREACHABLE` (503) : instance arrêtée, timeout ou erreur serveur ;
- `MISP_AUTHENTICATION_FAILED` (502) : clé API refusée ;
- `MISP_INVALID_RESPONSE` (502) : réponse inattendue ou erreur PyMISP non classée.

Le niveau DEBUG de PyMISP est désactivé explicitement : PyMISP peut journaliser les en-têtes HTTP, qui contiennent la clé API.

## Consultation des événements (US-018)

Rôles `reader`, `contributor`, `org_admin`. Le MISP interrogé est toujours celui configuré pour cette instance ; aucun paramètre de requête ne le change.

- `GET /api/v1/cti/events?q=&date_from=&date_to=&ioc_type=&limit=&cursor=` : page de métadonnées (sans attributs). `q` est un UUID d'événement (filtre exact) ou un texte cherché dans le titre. `next_cursor` est opaque et lié aux filtres et à la taille de page.
- `GET /api/v1/cti/events/{event_uuid}` : contexte, source, restrictions (TLP, distribution, groupe de partage, partageable) et attributs (5000 au plus). Un événement absent du MISP local renvoie 404.

Mêmes erreurs assainies que le diagnostic, plus `CONFLICT` (409) si aucun MISP n'est configuré et `VALIDATION_FAILED` (422) pour un filtre ou un curseur invalide.

## Création d'un événement local (US-019)

Rôles `contributor` et `org_admin` ; `reader`, `coordinator` et toute autre organisation sont refusés avant tout appel à MISP.

`POST /api/v1/cti/events` avec l'en-tête `Idempotency-Key` (UUID v4) et un corps `NewEvent` : `info`, `date` (jamais future), `threat_level_id`, `description`, `source` et `attributes` (1 à 500 IOC typés : `ip-src`, `ip-dst`, `domain`, `hostname`, `url`, `md5`, `sha1`, `sha256`, `sha512`, `email-src`, `filename`, `user-agent`, `AS`, `text`).

- Tout le corps est validé avant MISP (`app/creation.py`) : les erreurs reviennent ensemble en 422 avec un pointeur JSON par champ (`/attributes/2/value`), et rien n'est créé. La validation est syntaxique : elle n'atteste pas qu'un IOC est malveillant.
- L'événement est créé en diffusion `0` (organisation seule), non publié, attributs en diffusion héritée. La description et la source deviennent des attributs `comment` et `text` non détectables (`to_ids` faux).
- L'UUID de l'événement dérive de (organisation, clé). Une reprise avec la même clé et le même corps renvoie 200 et `replayed: true` sans doublon, y compris après une coupure entre MISP et le service. La même clé avec un autre corps donne 409 `IDEMPOTENCY_CONFLICT`. Le registre local `creations.sqlite3` ne garde que la clé, l'UUID, une empreinte du corps et l'utilisateur, jamais le contenu CTI.

## Observations et contexte ATT&CK (US-034)

Rôles `contributor` et `org_admin`. `POST /api/v1/cti/events/{event_uuid}/enrichments` avec `Idempotency-Key` et un corps `Enrichment` : `observations` (texte, date facultative), `confidence` (`faible`, `moderee`, `elevee` + justification d'au moins 10 caractères), `references` (URL http(s)) et `techniques` (identifiant + justification obligatoire).

- On ajoute seulement des attributs MISP non détectables (`to_ids` faux, diffusion héritée), marqués par un commentaire `ztc:observation`, `ztc:confiance=…`, `ztc:reference` ou `ztc:attack=Txxxx;jeu@version`. La diffusion, le TLP et l'historique MISP de l'événement ne changent pas ; le corps refuse tout champ de diffusion.
- Une technique doit appartenir au jeu figé `app/data/attack-enterprise-subset.json` (sous-ensemble d'ATT&CK Enterprise v15.1, révision 1), exposé par `GET /api/v1/cti/attack-techniques`. Le jeu et sa version sont enregistrés avec chaque association. Aucune technique n'est déduite automatiquement.
- Seuls les événements créés par l'organisation du MISP local (`Orgc` = `Org`) sont enrichis : un événement reçu d'une autre organisation donne 403 `ACCESS_DENIED`.
- La fiche (`GET /api/v1/cti/events/{uuid}`) renvoie `context` (observations, confiance, références, techniques) et `editable`. `confidence: null` signifie « confiance non évaluée » ; l'écran ne la présente jamais comme une certitude.
- Reprise avec la même clé : 200, aucun doublon (UUID d'attributs déterministes ; un élément identique déjà présent n'est pas réajouté). Autre corps avec la même clé : 409 `IDEMPOTENCY_CONFLICT`.

Le service réutilise un client PyMISP par URL et clé pendant 5 minutes (chaque ouverture coûte plusieurs requêtes) ; il est oublié après toute erreur MISP, et le diagnostic se reconnecte toujours.

## Tests sans Docker ni MISP

Depuis `services/cti` :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```

Les tests de diagnostic remplacent le client PyMISP par un faux client. La validation sur une instance MISP réelle reste une étape d'acceptation distincte.

## US-032 — Écriture d'un import reçu
`POST /internal/cti/misp-imports` (service:sharing) crée un événement local (diffusion organisation, non publié) dont
l'UUID est déterminé par (organisation, producteur, publication, version) : idempotent et repris après panne.
Provenance en étiquettes `ztc:*` (source, publication, version, empreinte, restrictions d'origine).
