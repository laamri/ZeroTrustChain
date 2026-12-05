# Service blockchain

Squelette US-002 : aucune logique métier.

| | |
|---|---|
| Port | 8003 |
| Santé | `GET /internal/chain/health` |
| Préfixes réservés | `/api/v1/chain`, `/internal/chain` (voir [api-owners.md](../../Docs/contracts/v1/api-owners.md)) |
| Configuration | [.env.example](.env.example) : `ORG_SLUG` obligatoire (`org-a`, `org-b`…) |

Tests sans Docker :

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
