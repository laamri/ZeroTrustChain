"""Validation par les JSON Schema du contrat (Docs/contracts/v1/schemas), jamais recopiés.

Le répertoire vient de ZTC_CONTRACT_SCHEMAS_DIR (image : /opt/ztc/schemas, contexte Compose
`contracts`) ou, à défaut, du dépôt.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

BASE = "https://contracts.zerotrustchain.local/v1/schemas/"


def schemas_dir() -> Path:
    env = os.environ.get("ZTC_CONTRACT_SCHEMAS_DIR", "").strip()
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    if len(here.parents) <= 3:
        raise RuntimeError("ZTC_CONTRACT_SCHEMAS_DIR non défini et dépôt introuvable")
    return here.parents[3] / "Docs" / "contracts" / "v1" / "schemas"


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    directory = schemas_dir()
    resources = []
    for path in sorted(directory.glob("*.schema.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        resources.append((BASE + path.name, Resource.from_contents(document)))
    registry = Registry().with_resources(resources)
    schema = json.loads((directory / name).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, registry=registry)


def errors(name: str, instance) -> list[str]:
    """Pointeurs JSON des écarts (jamais les valeurs : le clair peut contenir des IOC)."""
    found = sorted(validator(name).iter_errors(instance), key=lambda e: list(e.absolute_path))
    return ["/" + "/".join(str(p) for p in e.absolute_path) for e in found[:20]]
