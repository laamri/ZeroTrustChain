"""Configuration de la passerelle, lue uniquement depuis l'environnement.

Aucune valeur secrète n'est lue ici : les clés de session sont générées au premier
démarrage dans le volume de données de l'instance (voir app.keys).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SERVICE_NAME = "gateway"
ORG_SLUG_PATTERN = re.compile(r"^org-[a-z0-9]+(-[a-z0-9]+)*$")
ORG_ID_PATTERN = re.compile(r"^0x[0-9a-f]{64}$")
ORG_KINDS = ("participant", "governance")

# Bornes de la durée de session : une session est toujours limitée dans le temps.
SESSION_TTL_MIN = 300
SESSION_TTL_MAX = 12 * 3600


class ConfigError(RuntimeError):
    """Configuration absente ou invalide : le service refuse de démarrer."""


@dataclass(frozen=True)
class Settings:
    org_slug: str
    org_id: str
    org_name: str
    org_kind: str
    data_dir: Path
    app_env: str
    session_ttl_seconds: int = 3600
    login_max_failures_per_user: int = 5
    login_max_failures_per_client: int = 50
    login_window_seconds: int = 900
    # Durée de validité d'une invitation (US-016) : bornée, jamais illimitée.
    activation_ttl_seconds: int = 86_400
    # Dossier partagé (lecture seule pour les services) où la clé publique des jetons de service est publiée.
    public_key_dir: Path | None = None
    # Services de la même organisation vers lesquels la passerelle relaie /api/v1/<préfixe>/.
    upstreams: dict[str, str] = field(default_factory=dict)
    # Autorité du certificat TLS du service admin du coordinateur (HTTPS obligatoire, US-014).
    admin_ca_file: Path | None = None
    audit_retention_days: int = 90
    audit_max_events: int = 100_000


def _int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} doit être un entier") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} hors bornes [{minimum}, {maximum}]")
    return value


UPSTREAM_ENV = {"cti": "CTI_URL", "sharing": "SHARING_URL", "blockchain": "CHAIN_URL", "admin": "ADMIN_URL"}


def _upstreams() -> dict[str, str]:
    result = {}
    for service, var in UPSTREAM_ENV.items():
        url = os.environ.get(var, "").strip().rstrip("/")
        if not url:
            continue
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.path or parts.query:
            raise ConfigError(f"{var} invalide (attendu : http://hote:port)")
        result[service] = url
    return result


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    org_id = os.environ.get("ORG_ID", "").strip()
    if not ORG_ID_PATTERN.fullmatch(org_id):
        raise ConfigError("ORG_ID manquant ou invalide (attendu : 0x + 64 hexadécimaux minuscules)")
    org_kind = os.environ.get("ORG_KIND", "participant").strip()
    if org_kind not in ORG_KINDS:
        raise ConfigError("ORG_KIND invalide (participant ou governance)")
    org_name = os.environ.get("ORG_NAME", "").strip() or org_slug
    if len(org_name) > 80:
        raise ConfigError("ORG_NAME trop long (80 caractères maximum)")
    return Settings(
        org_slug=org_slug,
        org_id=org_id,
        org_name=org_name,
        org_kind=org_kind,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
        session_ttl_seconds=_int_env("SESSION_TTL_SECONDS", 3600, SESSION_TTL_MIN, SESSION_TTL_MAX),
        login_max_failures_per_user=_int_env("LOGIN_MAX_FAILURES_PER_USER", 5, 1, 100),
        login_max_failures_per_client=_int_env("LOGIN_MAX_FAILURES_PER_CLIENT", 50, 1, 10_000),
        login_window_seconds=_int_env("LOGIN_WINDOW_SECONDS", 900, 60, 86_400),
        activation_ttl_seconds=_int_env("ACTIVATION_TTL_SECONDS", 86_400, 900, 7 * 86_400),
        public_key_dir=Path(os.environ["SERVICE_TOKEN_PUBLIC_DIR"]) if os.environ.get("SERVICE_TOKEN_PUBLIC_DIR") else None,
        upstreams=_upstreams(),
        admin_ca_file=Path(os.environ["ADMIN_CA_FILE"]) if os.environ.get("ADMIN_CA_FILE") else None,
        audit_retention_days=_int_env("AUDIT_RETENTION_DAYS", 90, 1, 365),
        audit_max_events=_int_env("AUDIT_MAX_EVENTS", 100_000, 1000, 1_000_000),
    )
