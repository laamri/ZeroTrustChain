# Service cti

Squelette US-002 : aucune logique métier.

| | |
|---|---|
| Port | 8001 |
| Santé | `GET /internal/cti/health` |
| Préfixes réservés | `/api/v1/cti`, `/internal/cti` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` obligatoire (`org-a`, `org-b`…) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
