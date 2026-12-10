"""Configuration du service, lue uniquement depuis l'environnement.

Aucune valeur secrète n'a de défaut. Les clés de transaction ne sont jamais dans
l'environnement : seulement le **chemin** d'un fichier monté en lecture seule (US-013).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

SERVICE_NAME = "blockchain"
ORG_SLUG_PATTERN = re.compile(r"^org-[a-z0-9]+(-[a-z0-9]+)*$")
DEFAULT_CHAIN_ID = 20261
DEFAULT_CALLERS = ("sharing", "admin")


class ConfigError(RuntimeError):
    """Configuration absente ou invalide : le service refuse de démarrer."""


@dataclass(frozen=True)
class Settings:
    org_slug: str
    data_dir: Path
    app_env: str
    # Adaptateur de registre (US-013) : facultatif. Sans RPC ni manifeste, les routes de
    # transaction répondent 503 CHAIN_UNREACHABLE ; le reste du service fonctionne.
    chain_rpc_url: str | None = None
    chain_manifest_file: Path | None = None
    chain_id: int = DEFAULT_CHAIN_ID
    tx_key_file: Path | None = None           # compte de publication de l'organisation
    governance_key_file: Path | None = None   # compte de gouvernance : instance du coordinateur seulement
    allowed_callers: tuple[str, ...] = DEFAULT_CALLERS
    receipt_poll_seconds: float = 2.0
    # Index des événements (US-027) : bloc de départ (défaut : bloc de déploiement du manifeste).
    index_start_block: int | None = None
    index_confirmations: int = 0

    @property
    def ledger_configured(self) -> bool:
        return bool(self.chain_rpc_url and self.chain_manifest_file)


def _optional_path(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    return Path(value) if value else None


def load_settings() -> Settings:
    org_slug = os.environ.get("ORG_SLUG", "").strip()
    if not ORG_SLUG_PATTERN.fullmatch(org_slug):
        raise ConfigError("ORG_SLUG manquant ou invalide (attendu : org-a, org-b, ...)")
    chain_id_raw = os.environ.get("CHAIN_ID", str(DEFAULT_CHAIN_ID)).strip()
    if not chain_id_raw.isdigit() or int(chain_id_raw) < 1:
        raise ConfigError("CHAIN_ID invalide (entier positif attendu)")
    rpc = os.environ.get("CHAIN_RPC_URL", "").strip() or None
    if rpc and not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?/?", rpc):
        raise ConfigError("CHAIN_RPC_URL invalide (http(s)://hôte:port attendu, sans identifiants)")
    def _int_env(name: str, default: int | None) -> int | None:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return default
        if not raw.isdigit():
            raise ConfigError(f"{name} invalide (entier positif ou nul attendu)")
        return int(raw)

    callers = tuple(c.strip() for c in os.environ.get("ALLOWED_CALLERS", ",".join(DEFAULT_CALLERS)).split(",")
                    if c.strip())
    return Settings(
        org_slug=org_slug,
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        app_env=os.environ.get("APP_ENV", "development"),
        chain_rpc_url=rpc,
        chain_manifest_file=_optional_path("CHAIN_MANIFEST_FILE"),
        chain_id=int(chain_id_raw),
        tx_key_file=_optional_path("TX_KEY_FILE"),
        governance_key_file=_optional_path("GOVERNANCE_KEY_FILE"),
        allowed_callers=callers,
        index_start_block=_int_env("INDEX_START_BLOCK", None),
        index_confirmations=_int_env("INDEX_CONFIRMATIONS", 0),
    )
