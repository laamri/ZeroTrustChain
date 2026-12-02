"""Configuration du service, lue uniquement depuis l'environnement.

Aucune valeur secrète n'a de défaut : le squelette n'en utilise aucune.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

SERVICE_NAME = "blockchain"
ORG_SLUG_PATTERN = re.compile(r"^org-[a-z0-9]+(-[a-z0-9]+)*$")


class ConfigError(RuntimeError):
    """Configuration absente ou invalide : le service refuse de démarrer."""


@dataclass(frozen=True)
class Settings:
    org_slug: str
    data_dir: Path
    app_env: str


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    return Settings(
        org_slug=org_slug,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
    )
