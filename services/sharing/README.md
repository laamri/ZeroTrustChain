# Service sharing

Squelette US-002 : aucune logique métier.

| | |
|---|---|
| Port | 8002 |
| Santé | `GET /internal/sharing/health` |
| Préfixes réservés | `/api/v1/sharing`, `/exchange/v1`, `/internal/sharing` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` obligatoire (`org-a`, `org-b`…) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
