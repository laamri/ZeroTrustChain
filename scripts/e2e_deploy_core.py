"""Vérification de bout en bout de deploy-core sur le réseau Besu QBFT local (US-012).

Prérequis : `python infra/besu/scripts/besu_network.py up`, contrats compilés, et un répertoire
de secrets US-005 initialisé hors du dépôt (`python -m tools.secrets.cli init-secrets --org D`).

    python scripts/e2e_deploy_core.py --secrets-dir <hors dépôt> --report Docs/evidence/US-012/e2e.json

Chaque scénario lance la vraie commande `tools/chain/deploy_core.py` et vérifie son code de
sortie, le manifeste et la chaîne. Les manifestes de test sont écrits dans un répertoire
temporaire. Le rapport ne contient ni clé ni chemin de secret : uniquement des adresses publiques.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "libs" / "ztc_chain"))

from web3 import Web3  # noqa: E402

from ztc_chain import compat  # noqa: E402
from ztc_chain import manifest as mf  # noqa: E402

DEPLOY = ROOT / "tools" / "chain" / "deploy_core.py"
CONFIG = ROOT / "contracts" / "deploy" / "core.json"
ARTIFACT = ROOT / "contracts" / "artifacts" / "src" / "PublicationRegistry.sol" / "PublicationRegistry.json"


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--secrets-dir", required=True, help="répertoire US-005 (contient D/private/transaction_private.hex)")
    p.add_argument("--report")
    args = p.parse_args()

    key_file = Path(args.secrets_dir) / "D" / "private" / "transaction_private.hex"
    governance = json.loads((Path(args.secrets_dir) / "D" / "manifest.json").read_text(encoding="utf-8"))["keys"]["transaction"]["address"]
    w3 = compat.connect(args.rpc)
    work = Path(tempfile.mkdtemp(prefix="ztc-us012-"))
    manifest = work / "core-manifest.json"
    results: list[dict] = []

    def deploy(*extra: str, manifest_path: Path = manifest) -> int:
        cmd = [sys.executable, str(DEPLOY), "deploy", "--rpc", args.rpc, "--manifest", str(manifest_path),
               "--deployer-key-file", str(key_file), "--skip-compile", *extra]
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(out.stdout.rstrip())
        return out.returncode

    def check_cmd(manifest_path: Path = manifest, *extra: str) -> int:
        out = subprocess.run([sys.executable, str(DEPLOY), "check", "--rpc", args.rpc, "--manifest", str(manifest_path),
                              *extra], capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(out.stdout.rstrip())
        return out.returncode

    def record(criterion: str, name: str, ok: bool, **observed) -> None:
        results.append({"criterion": criterion, "check": name, "ok": bool(ok), **observed})
        print(f"[{'OK' if ok else 'ÉCHEC'}] {criterion} {name} {json.dumps(observed, ensure_ascii=False)}")

    def nonce() -> int:
        return w3.eth.get_transaction_count(Web3.to_checksum_address(governance))

    def variant(name: str, change) -> Path:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        change(data)
        path = work / f"{name}.json"
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    try:
        # CA1 / CA2 : déploiement sur chaîne propre (manifeste absent)
        n0 = nonce()
        code = deploy("--governance", governance)
        m = mf.load(manifest) if manifest.exists() else {}
        regs = m.get("contracts", {})
        record("CA1", "déploiement : manifeste complet et conforme au schéma", code == 0 and m.get("status") == "complete",
               exit=code, chain_id=m.get("chain", {}).get("chain_id"), transactions=nonce() - n0,
               contracts={k: {"address": v["address"], "artifact": v["artifact"], "mock": v["mock"]} for k, v in regs.items()})
        if code != 0:
            raise SystemExit("déploiement initial impossible : scénario interrompu")
        org, pub = regs["OrganizationRegistry"], regs["PublicationRegistry"]
        reg_contract = w3.eth.contract(address=org.get("address"), abi=org.get("abi"))
        pub_contract = w3.eth.contract(address=pub.get("address"), abi=pub.get("abi"))
        record("CA2", "code attendu aux deux adresses (hash du manifeste = code on-chain)",
               all(compat.code_hash(bytes(w3.eth.get_code(v["address"]))) == v["runtime_code_hash"] for v in regs.values()))
        compiled = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        record("CA2", "vrai PublicationRegistry (US-011) : artefact du dépôt, code compilé présent à l'adresse, aucun substitut",
               pub["artifact"] == "src/PublicationRegistry.sol:PublicationRegistry" and not any(v["mock"] for v in regs.values())
               and compat.matches_artifact(w3.eth.get_code(pub["address"]), compiled),
               artifact=pub["artifact"])
        record("CA2", "lecture fonctionnelle du registre des publications (MAX_RECIPIENTS, publication inconnue)",
               pub_contract.functions.MAX_RECIPIENTS().call() == 32
               and pub_contract.functions.latestVersion(b"" * 32).call() == 0
               and pub_contract.functions.publicationStatus(b"" * 32).call() == 0,
               max_recipients=pub_contract.functions.MAX_RECIPIENTS().call())
        record("CA2", "PublicationRegistry référence OrganizationRegistry",
               pub_contract.functions.organizationRegistry().call() == org.get("address"),
               reference=pub_contract.functions.organizationRegistry().call())
        record("CA2", "gouvernance du registre = compte D (US-005)",
               reg_contract.functions.governance().call().lower() == governance.lower())
        record("CA1", "smoke test de lecture (check)", check_cmd() == 0)

        # CA4 : réexécution sur environnement compatible : aucune transaction
        before, n1 = manifest.read_bytes(), nonce()
        code = deploy("--governance", governance)
        record("CA4", "réexécution compatible : réutilisation sans transaction ni nouvel environnement",
               code == 0 and nonce() == n1 and manifest.read_bytes() == before, exit=code, transactions=nonce() - n1)

        # CA3 : chaîne ou manifeste incompatible -> refus explicite, rien n'est déployé
        cases = {
            "chain_id différent dans le manifeste": variant("bad-chain", lambda d: d["chain"].update(chain_id=20262)),
            "genesis différent (chaîne réinitialisée)": variant("bad-genesis", lambda d: d["chain"].update(genesis_hash="0x" + "ab" * 32)),
            "adresse sans le code attendu": variant("bad-address", lambda d: d["contracts"]["PublicationRegistry"].update(address=governance)),
            "build compilé différent": variant("bad-build", lambda d: d["code_version"].update(build_id="solc-0_8_39-" + "0" * 40)),
            "manifeste non conforme (clé privée ajoutée)": variant("bad-secret", lambda d: d.update(deployer_private_key="0x" + "00" * 32)),
        }
        for name, path in cases.items():
            content, n2 = path.read_bytes(), nonce()
            code = deploy(manifest_path=path)
            record("CA3", f"refus : {name}", code == 3 and nonce() == n2 and path.read_bytes() == content,
                   exit=code, transactions=nonce() - n2)
        record("CA3", "refus : check sur un chain_id différent", check_cmd(cases["chain_id différent dans le manifeste"]) == 3)
        n3 = nonce()
        code = deploy("--expected-chain-id", "20262", manifest_path=work / "absent.json")
        record("CA3", "refus : nœud dont le chain_id n'est pas celui attendu", code == 3 and nonce() == n3, exit=code)
        mock_config = work / "core-mock.json"
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
        cfg["contracts"][1]["mock"] = True
        mock_config.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        n4 = nonce()
        code = deploy("--config", str(mock_config), manifest_path=work / "sans-mock.json")
        record("CA3", "refus : core.json qui déclare un substitut de test (aucune option ne l'autorise)",
               code == 2 and nonce() == n4 and not (work / "sans-mock.json").exists(), exit=code, transactions=nonce() - n4)
        old_env = variant("ancien-mock", lambda d: d["contracts"]["PublicationRegistry"].update(
            artifact="src/test/PublicationRegistryDeployMock.sol:PublicationRegistryDeployMock", mock=True))
        content, n4b = old_env.read_bytes(), nonce()
        code = deploy(manifest_path=old_env)
        record("CA3", "refus : manifeste d'un ancien environnement avec substitut (deploy et check)",
               code == 3 and check_cmd(old_env) == 3 and nonce() == n4b and old_env.read_bytes() == content,
               exit=code, transactions=nonce() - n4b)
        code = deploy("--allow-mock", manifest_path=work / "option.json")
        record("CA3", "refus : l'ancienne option --allow-mock n'existe plus", code == 2 and nonce() == n4b, exit=code)
        inside = ROOT / "deployments" / "_cle_interdite.hex"
        inside.parent.mkdir(exist_ok=True)
        shutil.copyfile(key_file, inside)
        try:
            out = subprocess.run([sys.executable, str(DEPLOY), "deploy", "--rpc", args.rpc, "--skip-compile",
                                  "--manifest", str(work / "cle.json"), "--deployer-key-file", str(inside)],
                                 capture_output=True, text=True)
        finally:
            inside.unlink()
        record("CA3", "refus : clé du déployeur placée dans le dépôt", out.returncode == 2, exit=out.returncode)

        # CA4 : reprise d'un manifeste partiel, puis réinitialisation explicite
        partial = variant("partial", lambda d: (d["contracts"].pop("PublicationRegistry"), d.update(status="partial")))
        n5 = nonce()
        code = deploy(manifest_path=partial)
        resumed = mf.load(partial)
        record("CA4", "reprise d'un déploiement interrompu : seul le contrat manquant est déployé",
               code == 0 and resumed["status"] == "complete" and nonce() - n5 == 1
               and resumed["contracts"]["OrganizationRegistry"]["address"] == org.get("address"),
               exit=code, transactions=nonce() - n5)
        n6 = nonce()
        code = deploy("--reset")
        new = mf.load(manifest)
        archived = sorted(work.glob("core-manifest.*.replaced.json"))
        record("CA4", "--reset explicite : ancien manifeste archivé, nouvel environnement",
               code == 0 and len(archived) == 1 and new["contracts"]["OrganizationRegistry"]["address"] != org.get("address"),
               exit=code, transactions=nonce() - n6, archived=len(archived))
        final = new
    finally:
        shutil.rmtree(work, ignore_errors=True)

    ok = all(r["ok"] for r in results)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump({"story": "US-012", "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                       "rpc": args.rpc, "chain_id": final["chain"]["chain_id"],
                       "note": "Aucune clé ni chemin de secret ; adresses publiques uniquement. Socle réel : OrganizationRegistry (US-007) "
                               "et PublicationRegistry (US-011), aucun substitut de test.",
                       "passed": sum(r["ok"] for r in results), "total": len(results), "results": results,
                       "manifest_example": {k: v for k, v in final.items() if k != "contracts"}
                       | {"contracts": {n: {k: v for k, v in c.items() if k != "abi"} for n, c in final["contracts"].items()}}},
                      f, ensure_ascii=False, indent=2)
            f.write("\n")
    print(f"{sum(r['ok'] for r in results)}/{len(results)} contrôles réussis")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
