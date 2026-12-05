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
| [testing.py](ztc_auth/testing.py) | Passerelle factice pour les tests (clés générées à la volée) |

Règles :

- l'utilisateur, l'organisation et le rôle ne viennent que de la session validée (passerelle) ou du jeton de service (services). Aucun `org_id`, rôle ou identifiant envoyé par le client n'est lu pour décider ; la passerelle retire `Cookie`, `Authorization` et tout en-tête non prévu avant de relayer ;
- un service n'accepte que les jetons émis pour lui (`aud = ztc:<service>`), par la passerelle de son organisation (`iss`, clé publique du volume `gateway-org-<x>-pub`), pour son `ORG_ID` ;
- les routes réservées aux appels de service (`service:*`, `org:*`) sont refusées tant que ce mécanisme n'est pas livré ; les sondes de santé sont publiques ;
- une action sur une ressource d'une autre organisation se refuse avec `require_same_org` ou par une recherche bornée à `principal.org_id`.

## Utilisation dans un service

```python
from ztc_auth import current_principal, install_service_authz, require_same_org

install_service_authz(app, service="sharing", org_slug=settings.org_slug, public_paths=(HEALTH_PATH,))

@app.post("/api/v1/sharing/drafts/{draft_id}/publish")
def publish(draft_id: str, principal = Depends(current_principal)):
    ...  # le rôle a déjà été vérifié par le middleware ; filtrer les données par principal.org_id
```

Variables : `ORG_ID` (obligatoire), `GATEWAY_PUBLIC_KEY_FILE` (défaut `/run/ztc/gateway-pub/service-token-ed25519.pub`), `ZTC_ROLE_MATRIX_FILE` (défaut : fichier du dépôt).

## Tests

```powershell
docker compose run --rm --no-deps --entrypoint python gateway-org-a -m pytest -q -p no:cacheprovider tests_ztc_auth
```
