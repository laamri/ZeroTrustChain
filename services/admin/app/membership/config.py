"""Paramètres des demandes d'adhésion (US-014) et de leur admission (US-015) ; aucune valeur secrète."""
from dataclasses import dataclass
from datetime import timedelta
import os
from pathlib import Path
import re

ORG_SLUG = re.compile(r"org-[a-z0-9]+(?:-[a-z0-9]+)*")
DEFAULT_GATEWAY_KEY = Path("/run/ztc/gateway-pub/service-token-ed25519.pub")
DEFAULT_CALLER_PUBLIC_DIR = Path("/run/ztc/admin-caller-pub")
LEDGER_URL = re.compile(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?/?")


class MembershipConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class MembershipSettings:
    database: Path
    # Passerelle du coordinateur : seule émettrice acceptée des jetons de service (aud ztc:admin).
    coordinator_org_slug: str = "org-d"
    gateway_public_key_file: Path = DEFAULT_GATEWAY_KEY
    tracking_ttl: timedelta = timedelta(days=90)
    submissions_per_window: int = 5
    submission_window: timedelta = timedelta(hours=1)
    status_reads_per_window: int = 30
    status_window: timedelta = timedelta(minutes=1)
    list_limit: int = 200
    # US-015 : service blockchain de D (compte de gouvernance) et clé d'appelant `service:admin`.
    ledger_url: str | None = None
    caller_key_file: Path | None = None
    caller_public_dir: Path = DEFAULT_CALLER_PUBLIC_DIR
    challenge_ttl: timedelta = timedelta(minutes=15)

    def __post_init__(self):
        if not ORG_SLUG.fullmatch(self.coordinator_org_slug):
            raise MembershipConfigError("COORDINATOR_ORG_SLUG invalide")
        if self.ledger_url and not LEDGER_URL.fullmatch(self.ledger_url):
            raise MembershipConfigError("BLOCKCHAIN_URL invalide (http(s)://hôte:port attendu, sans identifiants)")
        if self.ledger_url and self.caller_key_file is None:
            raise MembershipConfigError("Clé d'appelant du service admin requise avec BLOCKCHAIN_URL")


def load_membership_settings(data_dir: Path) -> MembershipSettings:
    key = os.environ.get("GATEWAY_PUBLIC_KEY_FILE")
    caller_dir = os.environ.get("ADMIN_CALLER_PUBLIC_DIR")
    return MembershipSettings(
        database=data_dir / "membership.sqlite3",
        coordinator_org_slug=os.environ.get("COORDINATOR_ORG_SLUG", "org-d"),
        gateway_public_key_file=Path(key) if key else DEFAULT_GATEWAY_KEY,
        ledger_url=os.environ.get("BLOCKCHAIN_URL", "").strip() or None,
        caller_key_file=data_dir / "caller-admin.key",
        caller_public_dir=Path(caller_dir) if caller_dir else DEFAULT_CALLER_PUBLIC_DIR,
    )
