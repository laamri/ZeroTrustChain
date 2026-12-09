"""Configuration du service, lue uniquement depuis l'environnement.

Aucune valeur secrète n'a de défaut : le squelette n'en utilise aucune.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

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
    directory: dict | None = None


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    names = ("DIRECTORY_URL", "DIRECTORY_CA_FILE", "DIRECTORY_COORDINATOR_ORG_ID", "DIRECTORY_IDENTITY_FILE",
             "DIRECTORY_KEY_MANIFEST_FILE", "DIRECTORY_RSA_PUBLIC_FILE", "DIRECTORY_REQUEST_SIGNING_KEY_FILE")
    directory = {name: os.environ.get(name, "").strip() for name in names}
    legacy_only = (any(os.environ.get(name, "").strip() for name in ("REQUEST_SIGNING_KID", "REQUEST_SIGNING_KEY_FILE"))
                   and not any(directory[name] for name in names[3:]))
    if legacy_only:
        # Existing US-021 raw-key configuration remains explicit; no fallback from partial US-020 material.
        directory = {}
    elif any(directory.values()):
        if not all(directory.values()):
            raise ConfigError("Configuration annuaire incomplète")
        url = urlsplit(directory["DIRECTORY_URL"])
        if (url.scheme != "https" or not url.hostname or url.username or url.password or url.path not in ("", "/")
                or url.query or url.fragment):
            raise ConfigError("DIRECTORY_URL doit être une origine HTTPS")
        if not re.fullmatch(r"0x[0-9a-f]{64}", directory["DIRECTORY_COORDINATOR_ORG_ID"]):
            raise ConfigError("Identifiant du coordinateur invalide")
        try:
            directory["CHAIN_ID"] = int(os.environ.get("CHAIN_ID", "20261"))
            if directory["CHAIN_ID"] < 1:
                raise ValueError()
        except ValueError:
            raise ConfigError("CHAIN_ID invalide") from None
    # ORG_ID est validé par install_service_authz (AuthConfigError) juste après le chargement.
    org_id = os.environ.get("ORG_ID", "").strip()
    return Settings(
        org_slug=org_slug,
        org_id=org_id,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
        directory=directory if any(directory.values()) else None,
    )
