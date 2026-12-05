# Service sharing

Squelette US-002 : aucune logique métier.

| | |
|---|---|
| Port | 8002 |
| Santé | `GET /internal/sharing/health` |
| Préfixes réservés | `/api/v1/sharing`, `/exchange/v1`, `/internal/sharing` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` (`org-a`, `org-b`…) et `ORG_ID` obligatoires ; `GATEWAY_PUBLIC_KEY_FILE` (clé publique de la passerelle) |
| Contrôle d'accès | [libs/ztc_auth](../../libs/ztc_auth/README.md) : jeton de service de la passerelle de l'organisation, rôles de la [matrice](../../Docs/contracts/v1/role-matrix.md), refus par défaut (US-009) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt -r ../../libs/ztc_auth/requirements.txt
$env:PYTHONPATH = "../../libs/ztc_auth"
python -m pytest -q
```
