# libs/ztc_chain — manifeste de déploiement et compatibilité de chaîne

Bibliothèque partagée, sans copie dans les services (même principe que `libs/ztc_auth`) :

| Module | Rôle |
|---|---|
| `ztc_chain.manifest` | Lecture, validation (schéma [deployment-manifest](../../Docs/contracts/v1/schemas/deployment-manifest.schema.json)) et écriture atomique du manifeste |
| `ztc_chain.compat` | Connexion Besu QBFT (`connect`), identité de chaîne (chain_id + genesis), contrôle du code déployé, comparaison au code compilé (valeurs immuables masquées) |

Utilisée par [deploy-core](../../tools/chain/README.md) (US-012) avant toute réutilisation d'un manifeste, et par le service blockchain (US-013) avant toute transaction.

Le schéma est lu dans `Docs/contracts/v1/schemas`, ou dans le dossier indiqué par `ZTC_CONTRACT_SCHEMAS_DIR` (image Docker).

```powershell
python -m pip install -r libs/ztc_chain/requirements.txt pytest
```

```powershell
python -m pytest -q libs/ztc_chain/tests
```
