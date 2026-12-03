"""Orchestre les mêmes contrôles que le pipeline GitHub Actions.

Prérequis : Python 3.12+, dépendances de requirements-ci.txt et Docker Compose v2.
Exécution : python scripts/ci.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "ci-summary.md"
RESULTS: list[tuple[str, bool]] = []


def run_step(name: str, command: list[str]) -> bool:
    print(f"\n{'=' * 72}\n[CI] {name}\n[CI] {' '.join(command)}\n{'=' * 72}", flush=True)
    completed = subprocess.run(command, cwd=ROOT, check=False)
    passed = completed.returncode == 0
    RESULTS.append((name, passed))
    status = "SUCCÈS" if passed else f"ÉCHEC (code {completed.returncode})"
    print(f"[CI] {name}: {status}", flush=True)
    return passed


def write_report() -> None:
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    passed = sum(ok for _, ok in RESULTS)
    lines = [
        "# Rapport CI ZeroTrustChain",
        "",
        f"Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}.",
        "",
        f"**Résultat : {passed}/{len(RESULTS)} étapes réussies.**",
        "",
        "| Étape | Résultat |",
        "|---|---|",
    ]
    lines.extend(f"| {name} | {'OK' if ok else 'ÉCHEC'} |" for name, ok in RESULTS)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    if shutil.which("docker") is None:
        print("[CI] Docker est requis pour exécuter les tests des services et du frontend.", file=sys.stderr)
        return 2

    python = sys.executable
    steps = [
        ("Tests unitaires du provisionnement des secrets",
         [python, "-m", "unittest", "discover", "-s", "tests/secrets", "-v"]),
        ("Validation des contrats, vecteurs cryptographiques et scan de secrets",
         [python, "tools/contracts/validate.py"]),
        ("Validation de la configuration Docker Compose",
         ["docker", "compose", "config", "--quiet"]),
        ("Construction des images des trois services et du frontend",
         ["docker", "compose", "build", "cti-org-a", "sharing-org-a", "blockchain-org-a", "web"]),
        ("Tests du service CTI",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "cti-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests du service Sharing",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "sharing-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests du service Blockchain",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "blockchain-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Compilation de production du frontend",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "npm",
          "web", "run", "build"]),
    ]

    for name, command in steps:
        if not run_step(name, command):
            write_report()
            print(f"\n[CI] Pipeline interrompu. Rapport : {REPORT.relative_to(ROOT)}", file=sys.stderr)
            return 1

    write_report()
    print(f"\n[CI] Toutes les étapes sont réussies. Rapport : {REPORT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
