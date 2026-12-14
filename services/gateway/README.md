# Service gateway (passerelle d'organisation)

US-020 : pour `publishProvisionedEncryptionKey` seulement, la passerelle émet depuis la session `org_admin` un jeton `ztc:sharing` et une délégation distincte `ztc:admin`. L'en-tête `X-ZTC-Admin-Delegation` reçu du navigateur est supprimé par l'allowlist ; la valeur transmise est générée côté serveur. Les jetons ne sont jamais rendus au navigateur. Voir [la procédure d'intégration](../../Docs/contracts/public-key-directory/integration.md).

Connexion, session et déconnexion des utilisateurs locaux d'une organisation (US-008). Une instance par organisation : `gateway-org-a`, `gateway-org-b`, et `gateway-org-d` pour le coordinateur. Chaque instance a ses propres comptes, sessions et clés.

| | |
|---|---|
| Port interne | 8000 (jamais publié : accès par le point d'entrée Nginx) |
| Santé | `GET /internal/gateway/health` |
| Routes | relais `/api/v1/cti/*`, `/api/v1/sharing/*`, `/api/v1/chain/*` (US-009) ; `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/session` ([contrat](../../Docs/contracts/v1/openapi/gateway.openapi.yaml)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG`, `ORG_ID`, `ORG_NAME`, `ORG_KIND` obligatoires ou contrôlés au démarrage |
| Données | volume `/data` : `gateway.sqlite3` et `keys/session-hmac.key` (0600, générée au premier démarrage) |

## Sécurité

- **Mots de passe** : Argon2id (`argon2-cffi`, profil RFC 9106 faible mémoire : t=3, m=64 Mio, p=4). Seul le hachage est stocké ; la base refuse tout autre format. Aucun mot de passe dans les journaux, les réponses ou les erreurs de validation.
- **Jeton de session** : JWT HS256 (`PyJWT`) signé par la clé de l'instance. Il porte l'utilisateur, l'organisation, le rôle, un identifiant de session et une expiration bornée (`SESSION_TTL_SECONDS`, 300 s à 12 h, 1 h par défaut).
- **Contrôle à chaque route protégée** : signature, algorithme, émetteur, audience, expiration ; organisation de l'instance ; session présente côté serveur, ni révoquée ni expirée ; compte actif dont le rôle n'a pas changé.
- **Déconnexion** : la session est révoquée en base ; le jeton capturé avant la déconnexion est ensuite refusé.
- **Cookie** : `__Host-cti_session`, `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, sans `Domain`. Le navigateur ne reçoit aucun secret d'organisation.
- **Essais limités** : 5 échecs par identifiant ou 50 par client sur 15 minutes, puis `429 RATE_LIMITED` avec `Retry-After`, même avec le bon mot de passe. Nginx ajoute une limite de débit en défense en profondeur.
- Un utilisateur inconnu, un mauvais mot de passe et un compte désactivé reçoivent la même réponse 401.

## Rôles et relais (US-009)

- Le middleware partagé [libs/ztc_auth](../../libs/ztc_auth/README.md) protège toutes les routes de la passerelle : refus par défaut, rôles des routes `/api/v1/auth/*` selon la [matrice](../../Docs/contracts/v1/role-matrix.md).
- `/api/v1/cti/*`, `/api/v1/sharing/*`, `/api/v1/chain/*` : la passerelle valide la session puis relaie vers le service **de sa propre organisation** (`CTI_URL`, `SHARING_URL`, `CHAIN_URL`) avec un jeton de service Ed25519 de 60 s (`aud = ztc:<service>`). Elle retire le cookie, tout en-tête `Authorization` du client et les en-têtes non prévus. Le service applique lui-même les rôles.
- `/api/v1/admin/*` (coordinateur, US-014) : relayé au service admin si `ADMIN_URL` (https) est défini ; `ADMIN_CA_FILE` désigne l'autorité de son certificat. Les routes anonymes du contrat partent sans jeton de service ; seuls le suivi d'une demande d'adhésion et la preuve de contrôle du compte (`account-challenge`, `account-proof`, US-015) transmettent l'`Authorization` du client (jeton de suivi). Les routes `/api/v1/directory/*` ne sont pas relayées.
- Clé de signature : `/data/keys/service-token-ed25519.key` (0600) ; clé publique publiée dans `SERVICE_TOKEN_PUBLIC_DIR` (volume `gateway-org-<x>-pub`, monté en lecture seule par les services).
- `/api/v1/auth/users` : la matrice réserve ces routes à `org_admin` (contrôle actif), mais elles ne sont pas livrées (hors périmètre) et répondent 404 après le contrôle.

## Comptes

L'initialisation est faite par l'opérateur, dans le conteneur de l'organisation :

```powershell
docker compose exec gateway-org-a python -m app.accounts seed-demo
```

```powershell
docker compose exec gateway-org-a python -m app.accounts create --username alice --role reader
```

```powershell
docker compose exec gateway-org-a python -m app.accounts list
```

`seed-demo` crée les comptes de [fixtures/demo-users.json](fixtures/demo-users.json) qui n'existent pas encore, avec des mots de passe aléatoires affichés **une seule fois**. `create` demande le mot de passe en saisie masquée (ou `--password-stdin`). `disable` / `enable` désactivent ou réactivent un compte ; la désactivation révoque ses sessions. Le rôle `coordinator` n'est accepté que sur l'instance de gouvernance (`ORG_KIND=governance`), qui n'accepte que lui.

### Collaborateurs depuis l'interface (US-016)

L'administrateur de l'organisation (`org_admin`) gère ses collaborateurs dans l'écran « Collaborateurs » ([app/collaborators.py](app/collaborators.py)) :

- **Inviter** (`POST /api/v1/auth/users`) crée un compte inactif (lecteur, analyste ou admin-org ; jamais coordinateur) et affiche une seule fois un lien `/#activation=<jeton>`. Le jeton (256 bits) n'est stocké qu'en SHA-256, sert une fois et expire après `ACTIVATION_TTL_SECONDS` (24 h par défaut, de 15 min à 7 j). En laboratoire, le lien est remis localement : aucun e-mail n'est envoyé.
- **Activer** (`POST /api/v1/auth/activations`, anonyme) : le collaborateur choisit son mot de passe (même politique et même limitation des essais que la connexion). Jeton inconnu, expiré, annulé ou déjà utilisé : même refus 401.
- **Changer le rôle ou désactiver** (`PATCH /api/v1/auth/users/{user_id}`) révoque immédiatement les sessions ouvertes du compte ; désactiver annule aussi l'invitation en cours. Un administrateur ne modifie pas son propre compte.
- **Nouvelle invitation** (`POST /api/v1/auth/users/{user_id}/invitation`) pour un compte jamais activé ; l'ancien lien devient invalide.

Chaque passerelle n'a que les comptes de son organisation : un compte d'une autre organisation est introuvable (404) et une session d'une autre organisation est refusée (401).

## Journal utilisateur local (US-059)

L'écran **Audit utilisateur** (`/#/audit`) et `GET /api/v1/auth/audit` sont réservés à `org_admin`.
L'organisation vient uniquement de la session validée ; le coordinateur n'a pas de droit global de lecture.
Filtres : `action` (operationId du contrat), `outcome`, `user_id` (UUID local), `limit` (1–100),
`before` (event_id de la page précédente). Les paramètres supplémentaires sont refusés ; réponse `no-store`.

Chaque mutation HTTP authentifiée du navigateur déclarée dans la matrice (POST/PUT/PATCH/DELETE)
enregistre une intention avant transmission, y compris les demandes ensuite refusées par rôle.
Le journal contient uniquement date UTC, utilisateur local, organisation, rôle, action, résultat HTTP,
UUID de corrélation généré par la passerelle et références typées disponibles (publication/version,
brouillon/import, opération, transaction). La corrélation part dans `X-Correlation-Id` vers le service
et revient au navigateur dans `X-Audit-Correlation-Id` ; une corrélation d'erreur propre au service peut être différente.
Les POST de diagnostic et de déconnexion sont inclus ; les connexions/activations anonymes,
appels internes et échanges signés inter-organisations ne sont pas attribués à un utilisateur par ce journal.

`succeeded` signifie **requête HTTP réussie**, `accepted` signifie **202, traitement en cours**.
`service_state` est l'état observé dans cette réponse, qui peut être `failed` malgré un HTTP 200.
La confirmation ultérieure d'une publication est à consulter dans son suivi et la chronologie existants.
L'attribution utilisateur locale complète la signature **du compte d'organisation** sur la chaîne :
elle ne prouve pas qu'un utilisateur possède la clé blockchain, ni que la donnée CTI est vraie.

Les corps de requête, URL brutes, paramètres, cookies, en-têtes d'identité client, mots de passe,
clés, jetons, invitations, justifications et contenu CTI ne sont jamais enregistrés. Une liste blanche
de métadonnées est extraite d'au plus 64 Kio de réponse en mémoire ; cette réponse n'est pas stockée.
La journalisation INFO d'httpx est désactivée car elle inclut les URL complètes. Cette protection porte
sur le journal applicatif ; les journaux d'accès du proxy/serveur relèvent de leur configuration opérateur.

Le fichier `/data/audit.sqlite3` appartient à l'instance (0600 sur POSIX, volume privé Compose).
`AUDIT_RETENTION_DAYS` vaut 90 (1–365), `AUDIT_MAX_EVENTS` vaut 100000 (1000–1000000).
Configurer ces variables dans le fichier d'environnement de l'organisation, puis recréer la passerelle.
Purge au démarrage, à chaque écriture et consultation ; SQLite secure_delete activé. Une instance arrêtée
ne purge pas tant qu'elle n'est pas redémarrée. Les sauvegardes ont leur propre politique opérateur.
L'opérateur ayant accès au volume peut lire/modifier/supprimer ce journal local : aucune immutabilité blockchain
n'est revendiquée. Aucun endpoint d'effacement ou d'export massif n'est exposé.

Si l'intention ne peut être enregistrée, la mutation n'est pas transmise (500).
Si l'écriture du résultat échoue après l'action, l'intention reste `started` (**résultat inconnu**)
et la réponse métier est conservée ; vérifier le suivi métier avant toute reprise. Une interruption de processus
laisse également cette intention visible. Les reprises HTTP sont des entrées séparées, pas de nouvelles
preuves blockchain ; l'idempotence métier existante reste appliquée.

## Tests sans Docker

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```
