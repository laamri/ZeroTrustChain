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

## Tests sans Docker ni MISP

Depuis `services/cti` :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```

Les tests de diagnostic remplacent le client PyMISP par un faux client. La validation sur une instance MISP réelle reste une étape d'acceptation distincte.
