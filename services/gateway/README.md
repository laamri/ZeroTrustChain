# Service gateway (passerelle d'organisation)

Connexion, session et déconnexion des utilisateurs locaux d'une organisation (US-008). Une instance par organisation : `gateway-org-a`, `gateway-org-b`, et `gateway-org-d` pour le coordinateur. Chaque instance a ses propres comptes, sessions et clés.

| | |
|---|---|
| Port interne | 8000 (jamais publié : accès par le point d'entrée Nginx) |
| Santé | `GET /internal/gateway/health` |
| Routes | `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/session` ([contrat](../../Docs/contracts/v1/openapi/gateway.openapi.yaml)) |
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

## Tests sans Docker

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
