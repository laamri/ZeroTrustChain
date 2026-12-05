# ztc_auth — authentification et autorisation partagées (US-009)

Bibliothèque unique importée par la passerelle et par les services `cti`, `sharing`, `blockchain`. Elle n'est jamais recopiée : les images Docker la reçoivent par le contexte additionnel Compose `ztc_auth` (`PYTHONPATH=/opt/ztc`), et la matrice des rôles par le contexte `contracts`.

## Principe

```
navigateur ──cookie __Host-cti_session──▶ gateway-org-a ──Bearer jeton de service (Ed25519, 60 s)──▶ sharing-org-a
                                          session validée                                         middleware ztc_auth :
                                          (US-008)                                                aud, iss, org_id, rôle
```

| Élément | Rôle |
|---|---|
| [matrix.py](ztc_auth/matrix.py) | Charge [role-matrix.v1.json](../../Docs/contracts/v1/role-matrix.v1.json), générée depuis les `x-roles` OpenAPI (`make roles-matrix`) |
| [middleware.py](ztc_auth/middleware.py) | Refus par défaut : route absente de la matrice → 404 ; sans identité → 401 ; rôle inconnu ou non autorisé → 403 |
| [service_tokens.py](ztc_auth/service_tokens.py) | Émission (passerelle, clé privée) et vérification (services, clé publique) des jetons de service |
| [fastapi_support.py](ztc_auth/fastapi_support.py) | `install_service_authz`, `install_authz`, erreurs problem+json, `current_principal`, `require_same_org` |
| [testing.py](ztc_auth/testing.py) | Passerelle et service appelant factices pour les tests (clés générées à la volée) |

Règles :

- l'utilisateur, l'organisation et le rôle ne viennent que de la session validée (passerelle) ou du jeton de service (services). Aucun `org_id`, rôle ou identifiant envoyé par le client n'est lu pour décider ; la passerelle retire `Cookie`, `Authorization` et tout en-tête non prévu avant de relayer ;
- un service n'accepte que les jetons émis pour lui (`aud = ztc:<service>`), par la passerelle de son organisation (`iss`, clé publique du volume `gateway-org-<x>-pub`), pour son `ORG_ID` ;
- les routes réservées aux appels de service (`service:*`) n'acceptent que des **jetons d'appelant** (US-013, ci-dessous) ; sans `allowed_callers`, elles restent refusées par défaut. Les routes `org:*` restent refusées ; les sondes de santé sont publiques ;
- une action sur une ressource d'une autre organisation se refuse avec `require_same_org` ou par une recherche bornée à `principal.org_id`.

## Utilisation dans un service

```python
from ztc_auth import current_principal, install_service_authz, require_same_org

install_service_authz(app, service="sharing", org_slug=settings.org_slug, public_paths=(HEALTH_PATH,))

@app.post("/api/v1/sharing/drafts/{draft_id}/publish")
def publish(draft_id: str, principal = Depends(current_principal)):
    ...  # le rôle a déjà été vérifié par le middleware ; filtrer les données par principal.org_id
```

## Appels de service à service (US-013)

Un service appelant (`sharing`, `admin`…) signe un jeton Ed25519 court (60 s max) avec **sa** clé : en-tête `kid = <appelant>`, `iss = ztc-service:<org>:<appelant>`, `aud = ztc:<service visé>`, `typ = service-call`, `role = service:<appelant>`. Le service visé vérifie la signature avec `CALLER_PUBLIC_KEY_DIR/<appelant>.pub` et n'accepte que les appelants listés :

```python
install_service_authz(app, service="blockchain", org_slug=..., public_paths=(HEALTH_PATH,),
                      allowed_callers=("sharing", "admin"))
```

Refus : appelant non listé, clé publique absente, signature d'une autre clé, mauvais émetteur, audience, type ou rôle, durée > 60 s → 401 ; appelant authentifié mais rôle absent des `x-roles` de la route → 403. Un jeton de la passerelle (utilisateur) n'ouvre jamais une route `service:*`. `CallerTokenIssuer` émet les jetons côté appelant ; `testing.FakeCaller` en fournit un jetable pour les tests.

Variables : `ORG_ID` (obligatoire), `CALLER_PUBLIC_KEY_DIR` (défaut `/run/ztc/callers`, appels de service), `GATEWAY_PUBLIC_KEY_FILE` (défaut `/run/ztc/gateway-pub/service-token-ed25519.pub`), `ZTC_ROLE_MATRIX_FILE` (défaut : fichier du dépôt).

## Tests

```powershell
docker compose run --rm --no-deps --entrypoint python gateway-org-a -m pytest -q -p no:cacheprovider tests_ztc_auth
```
