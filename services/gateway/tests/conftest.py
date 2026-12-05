import os
import secrets
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

# app.main crée l'application à l'import : il lui faut une organisation valide et un
# répertoire de données jetable (jamais le volume réel).
os.environ.setdefault("ORG_SLUG", "org-a")
os.environ.setdefault("ORG_ID", "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc")
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="ztc-gateway-import-"))

from fastapi.testclient import TestClient  # noqa: E402

from app import passwords  # noqa: E402
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

ORG_A_ID = "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc"
ORG_B_ID = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"


def make_settings(data_dir: Path, **overrides) -> Settings:
    base = Settings(org_slug="org-a", org_id=ORG_A_ID, org_name="Organisation A", org_kind="participant",
                    data_dir=data_dir, app_env="test")
    return replace(base, **overrides)


def new_password() -> str:
    # Mot de passe aléatoire par test : aucune valeur fixe dans le dépôt.
    return secrets.token_urlsafe(18)


class Org:
    """Instance de passerelle de test avec ses comptes."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.app = create_app(settings)
        # https : le cookie Secure n'est renvoyé que sur une origine sécurisée.
        self.client = TestClient(self.app, base_url=f"https://{settings.org_slug}.localhost")
        self.passwords: dict[str, str] = {}

    @property
    def store(self):
        return self.app.state.store

    def add_user(self, username: str, role: str, *, disabled: bool = False):
        password = new_password()
        self.passwords[username] = password
        return self.store.create_user(username, passwords.hash_password(password), role, disabled=disabled)

    def login(self, username: str, password: str | None = None, client: TestClient | None = None):
        client = client or self.client
        return client.post("/api/v1/auth/login",
                           json={"username": username, "password": password or self.passwords[username]})


@pytest.fixture
def org(tmp_path):
    o = Org(make_settings(tmp_path / "org-a"))
    o.add_user("admin-a", "org_admin")
    o.add_user("analyste-a", "contributor")
    o.add_user("lecteur-a", "reader")
    o.add_user("desactive-a", "reader", disabled=True)
    with o.client:
        yield o


@pytest.fixture
def org_b(tmp_path):
    o = Org(make_settings(tmp_path / "org-b", org_slug="org-b", org_id=ORG_B_ID, org_name="Organisation B"))
    o.add_user("admin-b", "org_admin")
    with o.client:
        yield o
