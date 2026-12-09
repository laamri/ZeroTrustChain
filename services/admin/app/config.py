"""Public-key directory configuration. No generated identity or mock fallback."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent.parent.parent
ORG_ID = re.compile(r"0x[0-9a-f]{64}")


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    coordinator_org_id: str
    database: Path
    contracts: Path = ROOT / "Docs/contracts"
    chain_id: int = 20261
    admission_url: str | None = None
    admission_ca: Path | None = None
    admission_cert: Path | None = None
    admission_key: Path | None = None
    rpc_url: str | None = None
    manifest_file: Path | None = None

    def __post_init__(self):
        if not ORG_ID.fullmatch(self.coordinator_org_id) or int(self.coordinator_org_id[2:], 16) == 0:
            raise ConfigError("DIRECTORY_COORDINATOR_ORG_ID missing or invalid")
        if not isinstance(self.chain_id, int) or self.chain_id < 1:
            raise ConfigError("CHAIN_ID invalid")
        if self.admission_url:
            url = urlsplit(self.admission_url)
            if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
                raise ConfigError("ADMISSION_BASE_URL must be an HTTPS origin without credentials")
            if url.path not in ("", "/"):
                raise ConfigError("ADMISSION_BASE_URL must not contain a path")
            if not all((self.admission_ca, self.admission_cert, self.admission_key)):
                raise ConfigError("Admission mTLS CA, client certificate and key files required")
        if bool(self.rpc_url) != bool(self.manifest_file):
            raise ConfigError("CHAIN_RPC_URL and CHAIN_MANIFEST_FILE must be configured together")


def load_settings():
    def path(name):
        return Path(os.environ[name]) if os.environ.get(name) else None
    try:
        chain_id = int(os.environ.get("CHAIN_ID", "20261"))
    except ValueError:
        raise ConfigError("CHAIN_ID invalid") from None
    return Settings(
        coordinator_org_id=os.environ.get("DIRECTORY_COORDINATOR_ORG_ID", ""),
        database=Path(os.environ.get("DATA_DIR", "./data/admin")) / "directory.sqlite3",
        contracts=Path(os.environ.get("DIRECTORY_CONTRACTS_DIR", str(ROOT / "Docs/contracts"))),
        chain_id=chain_id, admission_url=os.environ.get("ADMISSION_BASE_URL") or None,
        admission_ca=path("ADMISSION_CA_FILE"), admission_cert=path("ADMISSION_CLIENT_CERT_FILE"),
        admission_key=path("ADMISSION_CLIENT_KEY_FILE"), rpc_url=os.environ.get("CHAIN_RPC_URL") or None,
        manifest_file=path("CHAIN_MANIFEST_FILE"),
    )
