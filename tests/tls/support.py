"""Rendu Compose isolé : aucun fichier .env personnel ni secret local n'est lu."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[2]


def render(kind="app", side="a", *, tls_dir=None):
    env = os.environ.copy()
    # Conserver l'environnement système nécessaire au plugin Docker sur Windows,
    # mais retirer toutes les substitutions Compose et les fichiers d'environnement implicites.
    sources = [ROOT / "compose.yaml", ROOT / "compose.recipe.yaml", ROOT / "infra/besu/docker-compose.yml",
               ROOT / "infra/besu/compose.recipe.yaml", ROOT / "infra/misp/compose.recipe.yaml",
               ROOT / "infra/misp/misp-a/docker-compose.yml"]
    names = {name for path in sources for name in re.findall(r"\$\{([A-Z][A-Z0-9_]*)", path.read_text(encoding="utf-8"))}
    for name in names | {key for key in env if key.startswith("COMPOSE_")}:
        env.pop(name, None)
    env.update(RECIPE_TLS_DIR=str(tls_dir or ROOT / ".secrets/test-unused"), RECIPE_MISP_SIDE=side,
               BOOTNODE_ENODE="enode://" + "11" * 64 + "@172.30.40.11:30303")
    with tempfile.TemporaryDirectory(prefix="ztc-tls-config-") as temporary:
        directory = Path(temporary)
        env_file = directory / "test.env"
        if kind == "app":
            base = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
            for service in base["services"].values():
                if "env_file" in service:
                    service["env_file"] = [item for item in service["env_file"] if item.get("required", True)]
            first = directory / "base.yaml"
            first.write_text(yaml.safe_dump(base, allow_unicode=True), encoding="utf-8")
            overlay = ROOT / "compose.recipe.yaml"
            project_dir = ROOT
            env_file.write_text("", encoding="utf-8")
        elif kind == "misp":
            project_dir = ROOT / "infra/misp" / f"misp-{side}"
            first = project_dir / "docker-compose.yml"
            overlay = ROOT / "infra/misp/compose.recipe.yaml"
            template = (project_dir / "template.env").read_text(encoding="utf-8")
            for name in ("ADMIN_PASSWORD", "MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD", "REDIS_PASSWORD"):
                template = template.replace(f"{name}=\n", f"{name}={secrets.token_urlsafe(24)}\n", 1)
            env_file.write_text(template, encoding="utf-8")
        elif kind == "besu":
            project_dir = ROOT / "infra/besu"
            first = project_dir / "docker-compose.yml"
            overlay = project_dir / "compose.recipe.yaml"
            env_file.write_text("", encoding="utf-8")
        else:
            raise ValueError(kind)
        result = subprocess.run(["docker", "compose", "--project-directory", str(project_dir),
                                 "--env-file", str(env_file), "-f", str(first), "-f", str(overlay),
                                 "--profile", "*", "config", "--format", "json"], env=env,
                                capture_output=True, text=True, encoding="utf-8", check=False)
        if result.returncode:
            raise AssertionError(f"Échec du rendu {kind} : {result.stderr}")
        return json.loads(result.stdout)
