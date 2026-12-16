"""Run Slither on a fresh compilation; preserve findings without treating them as a clean bill of health.

Install contracts/requirements-analysis.txt in a separate venv, then:
    python contracts/scripts/analyze.py --output reports/us052-static-analysis.json
The report is written even when findings exist. A nonzero exit means tooling/compilation failed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output_path = args.output.resolve()
    with tempfile.TemporaryDirectory(prefix="ztc-us052-") as temp:
        artifacts = Path(temp) / "artifacts"
        subprocess.run(["node", str(ROOT / "scripts/analysis-input.mjs"), str(artifacts)], check=True, cwd=ROOT)
        raw_path = Path(temp) / "slither.json"
        command = [sys.executable, "-m", "slither", ".", "--compile-force-framework", "hardhat",
                   "--hardhat-ignore-compile", "--npx-disable", "--hardhat-artifacts-directory", str(artifacts),
                   "--json", str(raw_path)]
        completed = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)
        if not raw_path.exists():
            print(completed.stderr, file=sys.stderr)
            return 2
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        if not raw.get("success"):
            print(raw.get("error") or completed.stderr, file=sys.stderr)
            return 2
        build = json.loads((artifacts / "build-info/analysis.json").read_text(encoding="utf-8"))
        findings = []
        for finding in raw["results"].get("detectors", []):
            findings.append({key: finding[key] for key in ("check", "impact", "confidence", "description", "id")})
            findings[-1]["locations"] = [
                {"file": element["source_mapping"]["filename_relative"].replace("\\", "/"),
                 "lines": element["source_mapping"]["lines"]}
                for element in finding["elements"]
            ]
        report = {
            "story": "SCRUM-62 / US-052",
            "tools": {name: importlib.metadata.version(name) for name in ("slither-analyzer", "crytic-compile")},
            "compiler": build["solcLongVersion"],
            "settings": {key: build["input"]["settings"][key] for key in ("optimizer", "evmVersion")},
            "source_sha256_lf": {name: hashlib.sha256(source["content"].encode()).hexdigest()
                                 for name, source in build["input"]["sources"].items()},
            "compiler_diagnostics": build["output"].get("errors", []),
            "analysis_success": True,
            "tool_exit_code": completed.returncode,
            "findings": findings,
            "limits": "Production sources only; detectors are heuristic. Findings require triage; absence of findings is not proof of safety.",
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Slither completed: {len(findings)} findings; report: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
