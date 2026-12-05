"""Manifeste de déploiement des contrats du socle (US-012).

Format : Docs/contracts/v1/schemas/deployment-manifest.schema.json. Le manifeste ne contient
que des données publiques ; il est écrit par tools/chain/deploy_core.py et lu, en lecture
seule, par le service blockchain (US-013).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

FORMAT = "ztc-core-deployment/1"
SCHEMA_NAME = "deployment-manifest.schema.json"
SCHEMAS_ENV = "ZTC_CONTRACT_SCHEMAS_DIR"
# Dépôt : libs/ztc_chain/ztc_chain/manifest.py -> racine = parents[3]
REPO_SCHEMAS = Path(__file__).resolve().parents[3] / "Docs" / "contracts" / "v1" / "schemas"


class ManifestError(ValueError):
    """Manifeste absent, illisible ou non conforme au contrat."""


def schemas_dir() -> Path:
    return Path(os.environ.get(SCHEMAS_ENV) or REPO_SCHEMAS)


def _validator() -> Draft202012Validator:
    directory = schemas_dir()
    resources = []
    for p in directory.glob("*.schema.json"):
        doc = json.loads(p.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc)))
    schema = json.loads((directory / SCHEMA_NAME).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, registry=Registry().with_resources(resources), format_checker=FormatChecker())


def validate(manifest: dict) -> dict:
    errors = sorted(_validator().iter_errors(manifest), key=lambda e: list(e.absolute_path))
    if errors:
        first = errors[0]
        where = "/" + "/".join(str(p) for p in first.absolute_path)
        raise ManifestError(f"manifeste non conforme ({len(errors)} erreur(s)) : {where} {first.message[:160]}")
    return manifest


def load(path: str | Path) -> dict:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ManifestError(f"manifeste introuvable : {path}") from None
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"manifeste illisible : {type(exc).__name__}") from None
    if not isinstance(data, dict):
        raise ManifestError("manifeste illisible : objet JSON attendu")
    return validate(data)


def write_atomic(path: str | Path, manifest: dict) -> None:
    """Valide puis écrit le manifeste en une seule opération de renommage."""
    validate(manifest)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
