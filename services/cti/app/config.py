"""Configuration du service CTI et de son instance MISP locale."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

SERVICE_NAME = "cti"
ORG_SLUG_PATTERN = re.compile(r"^org-[a-z0-9]+(-[a-z0-9]+)*$")
ORG_ID_PATTERN = re.compile(r"^0x[0-9a-f]{64}$")


class ConfigError(RuntimeError):
    """Configuration absente ou invalide : le service refuse de démarrer."""


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} doit être un booléen.")


@dataclass(frozen=True)
class Settings:
    org_slug: str
    org_id: str
    data_dir: Path
    app_env: str
    misp_secrets_dir: Path
    misp_timeout_seconds: float
    misp_tls_verify: bool
    misp_ca_bundle_file: Path | None


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    org_id = os.environ.get("ORG_ID", "").strip()
    if not ORG_ID_PATTERN.fullmatch(org_id):
        raise ConfigError("ORG_ID manquant ou invalide (attendu : 0x + 64 caractères hexadécimaux minuscules)")
    try:
        timeout = float(os.environ.get("MISP_TIMEOUT_SECONDS", "5"))
    except ValueError as exc:
        raise ConfigError("MISP_TIMEOUT_SECONDS invalide.") from exc
    if not 1 <= timeout <= 30:
        raise ConfigError("MISP_TIMEOUT_SECONDS doit être compris entre 1 et 30.")
    if not _env_bool("MISP_TLS_VERIFY", True):
        raise ConfigError("La validation TLS MISP ne peut pas être désactivée ; fournissez MISP_CA_BUNDLE_FILE pour une CA privée.")
    ca_bundle = os.environ.get("MISP_CA_BUNDLE_FILE", "").strip()
    return Settings(
        org_slug=org_slug,
        org_id=org_id,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
        misp_secrets_dir=Path(os.environ.get("MISP_SECRETS_DIR", "/run/ztc/misp-secrets")),
        misp_timeout_seconds=timeout,
        misp_tls_verify=_env_bool("MISP_TLS_VERIFY", True),
        misp_ca_bundle_file=Path(ca_bundle) if ca_bundle else None,
    )
