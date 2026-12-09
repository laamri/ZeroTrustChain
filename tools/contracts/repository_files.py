"""Files eligible for the repository secret scan, including new source files."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path


def source_files(root: Path) -> list[Path]:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            capture_output=True, check=False,
        )
    except FileNotFoundError:
        result = None
    if result is not None and result.returncode == 0:
        names = set(result.stdout.decode("utf-8").split("\0")) - {""}
        return [root / name for name in sorted(names) if (root / name).is_file()]

    # Exported source archives have no Git index. Prune generated directories
    # before walking them, so dependencies and local private volumes stay out.
    excluded = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "coverage"}
    local_paths = {"contracts/artifacts", "contracts/cache", "infra/besu/generated",
                   "data", ".ztc-secrets", ".secrets", "secrets", "deployments"}
    files = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in excluded
                         and (Path(directory) / d).relative_to(root).as_posix() not in local_paths)
        files.extend(Path(directory) / name for name in sorted(names) if not name.endswith(".pyc"))
    return files
