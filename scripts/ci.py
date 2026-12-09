"""Orchestre les mêmes contrôles que le pipeline GitHub Actions.

Prérequis : Python 3.12+, Node 24+, dépendances de requirements-ci.txt et Docker Compose v2.
Exécution : python scripts/ci.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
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


def run_secret_tests(python: str) -> bool:
    """Isole cryptography des tests secrets de la version exigée par les contrats."""
    with tempfile.TemporaryDirectory(prefix="zerotrustchain-ci-") as temp:
        env_dir = Path(temp) / "secrets-venv"
        if not run_step("Créer l'environnement isolé des tests secrets",
                        [python, "-m", "venv", str(env_dir)]):
            return False

        venv_python = env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if not run_step("Installer les dépendances des tests secrets",
                        [str(venv_python), "-m", "pip", "install", "--disable-pip-version-check",
                         "-r", "requirements-secrets.txt"]):
            return False

        return run_step("Tests unitaires du provisionnement des secrets",
                        [str(venv_python), "-m", "unittest", "discover",
                         "-s", "tests/secrets", "-v"])


def main() -> int:
    node, npm = shutil.which("node"), shutil.which("npm")
    if shutil.which("docker") is None or node is None or npm is None:
        print("[CI] Python 3.12+, Node 24+ avec npm et Docker Compose sont requis.",
              file=sys.stderr)
        return 2

    python = sys.executable
    if not run_secret_tests(python):
        write_report()
        print(f"\n[CI] Pipeline interrompu. Rapport : {REPORT.relative_to(ROOT)}",
              file=sys.stderr)
        return 1

    steps = [
        ("Validation des contrats, vecteurs cryptographiques et scan de secrets",
         [python, "tools/contracts/validate.py"]),
        ("Tests du périmètre du scan de secrets",
         [python, "-m", "unittest", "discover", "-s", "tests/contracts", "-v"]),
        ("Tests du corpus synthétique et du chargement MISP",
         [python, "-m", "unittest", "discover", "-s", "tests/cti", "-v"]),
        ("Tests des configurations Besu et MISP",
         [python, "-m", "unittest", "discover", "-s", "tests/infra", "-v"]),
        ("Installation reproductible des outils Solidity",
         [npm, "--prefix", "contracts", "ci", "--no-audit", "--no-fund"]),
        ("Compilation Solidity sans modifier l'ABI publiée",
         [node, "contracts/scripts/run.mjs", "build"]),
        ("Tests Solidity et vérification de l'ABI publiée",
         [node, "contracts/scripts/run.mjs", "test"]),
        ("Validation de la configuration Docker Compose",
         ["docker", "compose", "config", "--quiet"]),
        ("Construction des images des services, de la passerelle et du frontend",
         ["docker", "compose", "build", "cti-org-a", "sharing-org-a", "blockchain-org-a", "gateway-org-a", "web"]),
        ("Tests du service CTI",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "cti-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests du service Sharing",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "sharing-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests du service Blockchain",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "blockchain-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests de la passerelle (connexion, sessions, comptes, relais, rôles) et de libs/ztc_auth",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "python",
          "gateway-org-a", "-m", "pytest", "-q", "-p", "no:cacheprovider"]),
        ("Tests du frontend (masquage des actions selon la matrice des rôles)",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "npm", "web", "test"]),
        ("Compilation de production du frontend",
         ["docker", "compose", "run", "--rm", "--no-deps", "--entrypoint", "npm",
          "web", "run", "build"]),
    ]

    for name, command in steps:
        if not run_step(name, command):
            write_report()
            print(f"\n[CI] Pipeline interrompu. Rapport : {REPORT.relative_to(ROOT)}",
                  file=sys.stderr)
            return 1

    write_report()
    print(f"\n[CI] Toutes les étapes sont réussies. Rapport : {REPORT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
