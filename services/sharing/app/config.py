"""Configuration du service, lue uniquement depuis l'environnement.

Aucune valeur secrète n'a de défaut : le squelette n'en utilise aucune.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

SERVICE_NAME = "sharing"
ORG_SLUG_PATTERN = re.compile(r"^org-[a-z0-9]+(-[a-z0-9]+)*$")


class ConfigError(RuntimeError):
    """Configuration absente ou invalide : le service refuse de démarrer."""


@dataclass(frozen=True)
class Settings:
    org_slug: str
    org_id: str
    data_dir: Path
    app_env: str


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    # ORG_ID est validé par install_service_authz (AuthConfigError) juste après le chargement.
    org_id = os.environ.get("ORG_ID", "").strip()
    return Settings(
        org_slug=org_slug,
        org_id=org_id,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
    )
