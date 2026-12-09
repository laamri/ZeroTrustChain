"""Paramètres des demandes d'adhésion. Valeurs validées pour US-014 ; aucune valeur secrète."""
from dataclasses import dataclass
from datetime import timedelta
import os
from pathlib import Path
import re

ORG_SLUG = re.compile(r"org-[a-z0-9]+(?:-[a-z0-9]+)*")
DEFAULT_GATEWAY_KEY = Path("/run/ztc/gateway-pub/service-token-ed25519.pub")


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

    def __post_init__(self):
        if not ORG_SLUG.fullmatch(self.coordinator_org_slug):
            raise MembershipConfigError("COORDINATOR_ORG_SLUG invalide")


def load_membership_settings(data_dir: Path) -> MembershipSettings:
    key = os.environ.get("GATEWAY_PUBLIC_KEY_FILE")
    return MembershipSettings(
        database=data_dir / "membership.sqlite3",
        coordinator_org_slug=os.environ.get("COORDINATOR_ORG_SLUG", "org-d"),
        gateway_public_key_file=Path(key) if key else DEFAULT_GATEWAY_KEY,
    )
