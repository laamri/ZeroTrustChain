"""deploy-core : compile et déploie les contrats du socle, puis publie leur manifeste (SCRUM-22 / US-012).

    python tools/chain/deploy_core.py deploy --deployer-key-file <hors dépôt>
    python tools/chain/deploy_core.py check

Ordre et références : contracts/deploy/core.json (OrganizationRegistry US-007, puis le vrai
PublicationRegistry US-011 qui reçoit l'adresse du registre). Compilateur fixé par
contracts/hardhat.config.ts (solc 0.8.39, london, optimiseur 200) ; deploy-core refuse un build
compilé avec d'autres réglages. Aucun substitut de test n'est déployable : un contrat marqué
`mock` dans core.json est refusé (code 2), un manifeste qui en contient un est incompatible (code 3).

Réexécution :
- manifeste absent : déploiement complet ;
- manifeste compatible (même chaîne, même genesis, même code compilé, code présent aux adresses) :
  réutilisé sans aucune transaction ; un manifeste « partial » est repris là où il s'est arrêté ;
- manifeste incompatible ou illisible : refus explicite (code 3). `--reset` archive l'ancien
  manifeste et déploie un nouvel environnement : jamais sans cette option.

La clé du déployeur est lue dans un fichier hors du dépôt (clé de transaction US-005) ; elle
signe localement et n'est jamais affichée, journalisée ni écrite dans le manifeste.

Gouvernance multi-signatures (SCRUM-73 / US-063) : `--config contracts/deploy/core-multisig.json
--governance-members 0x…,0x…,0x…,0x… --governance-threshold 3` déploie d'abord ConsortiumGovernance
(`$members`, `$threshold`), puis le registre dont elle est la gouvernance (`@ConsortiumGovernance`),
puis la lie au registre (`after` : `bindRegistry`, idempotent à la reprise grâce à `done_when`).
Le champ `governance` du manifeste devient alors l'adresse du contrat de gouvernance.

Extension (SCRUM-49 / US-043) : `--extend` ajoute à un manifeste complet les contrats de la configuration
qui n'y figurent pas encore (ex. AssessmentRegistry), sans redéployer ni remplacer les contrats existants
ni leurs preuves. Refusé si l'environnement, la chaîne, la gouvernance ou le code déjà déployé diffèrent,
ou si les contrats existants ne sont pas, dans l'ordre, le début de la configuration.

Codes de sortie : 0 succès, 2 configuration, 3 incompatibilité ou refus, 4 transaction échouée,
5 nœud injoignable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "libs" / "ztc_chain"))

from eth_account import Account  # noqa: E402
from web3 import Web3  # noqa: E402
from web3.exceptions import Web3Exception  # noqa: E402

from ztc_chain import compat  # noqa: E402
from ztc_chain import manifest as mf  # noqa: E402

CONTRACTS = ROOT / "contracts"
CONFIG = CONTRACTS / "deploy" / "core.json"
DEFAULT_CHAIN_ID = 20261
KEY_PATTERN = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
RECEIPT_TIMEOUT = 120


class DeployError(RuntimeError):
    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


def log(message: str) -> None:
    print(f"[deploy-core] {message}", flush=True)


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------------ build
def compile_contracts() -> None:
    # --force : un seul build complet (Hardhat compile sinon par morceaux et mélange les build-info).
    log("compilation complète : node contracts/scripts/run.mjs compile --force (solc et réglages verrouillés)")
    result = subprocess.run(["node", str(CONTRACTS / "scripts" / "run.mjs"), "compile", "--force"], cwd=CONTRACTS)
    if result.returncode != 0:
        raise DeployError("compilation échouée", 2)


def load_config(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    return json.loads(raw), "0x" + hashlib.sha256(raw).hexdigest()


def load_artifact(ref: str) -> dict:
    source, _, name = ref.partition(":")
    path = CONTRACTS / "artifacts" / source / f"{name}.json"
    if not path.exists():
        raise DeployError(f"artefact absent : {ref} (compiler d'abord)", 2)
    return json.loads(path.read_text(encoding="utf-8"))


def build_info(build_id: str) -> dict:
    path = CONTRACTS / "artifacts" / "build-info" / f"{build_id}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def check_build(config: dict, artifacts: dict[str, dict]) -> str:
    """Un seul build, compilé avec exactement les réglages de la configuration."""
    ids = {a["buildInfoId"] for a in artifacts.values()}
    if len(ids) != 1:
        raise DeployError(f"artefacts issus de builds différents : {sorted(ids)} ; recompiler", 2)
    build_id = ids.pop()
    info = build_info(build_id)
    settings = info["input"]["settings"]
    expected = config["compiler"]
    actual = {"solc": info["solcVersion"], "evm_version": settings.get("evmVersion"),
              "optimizer": {"enabled": bool(settings["optimizer"]["enabled"]), "runs": int(settings["optimizer"]["runs"])}}
    if actual != expected:
        raise DeployError(f"réglages du compilateur {actual} ≠ {expected} (contracts/deploy/core.json)", 2)
    return build_id


def git_version() -> tuple[str, bool]:
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "contracts"], cwd=ROOT,
                                capture_output=True, text=True).stdout.strip())
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise DeployError("version git introuvable", 2)
    return commit, dirty


# ------------------------------------------------------------------ clé
def load_deployer(path: Path):
    """Clé de transaction lue hors du dépôt ; seule l'adresse publique sort de cette fonction."""
    resolved = path.resolve()
    if resolved == ROOT or ROOT in resolved.parents:
        raise DeployError("la clé du déployeur doit rester hors du dépôt Git", 2)
    try:
        text = resolved.read_text(encoding="utf-8").strip()
    except OSError:
        raise DeployError("fichier de clé du déployeur illisible", 2) from None
    if not KEY_PATTERN.fullmatch(text):
        raise DeployError("fichier de clé du déployeur invalide (64 hexadécimaux attendus)", 2)
    return Account.from_key(text)


# ------------------------------------------------------------------ chaîne
def connect(rpc: str) -> Web3:
    w3 = compat.connect(rpc)
    try:
        w3.eth.chain_id  # noqa: B018 - premier appel = test de connexion
    except Exception:  # noqa: BLE001 - le détail réseau peut contenir l'URL complète
        raise DeployError(f"nœud injoignable : {rpc}", 5) from None
    return w3


def resolve_arg(value, *, governance: str, deployed: dict[str, dict], params: dict | None = None):
    if isinstance(value, str) and value == "$governance":
        return governance
    if isinstance(value, str) and value in ("$members", "$threshold"):
        params = params or {}
        if params.get(value) is None:
            raise DeployError(f"{value} requis par la configuration : --governance-members et --governance-threshold", 2)
        return params[value]
    if isinstance(value, str) and value.startswith("@"):
        name = value[1:]
        if name not in deployed:
            raise DeployError(f"référence {value} avant son déploiement (ordre de core.json)", 2)
        return deployed[name]["address"]
    return value


def same(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str) and a.startswith("0x") and b.startswith("0x"):
        return a.lower() == b.lower()
    return a == b


def governance_params(args) -> dict:
    """US-063 : membres et seuil de la gouvernance multi-signatures, validés avant toute transaction."""
    members = getattr(args, "governance_members", None)
    threshold = getattr(args, "governance_threshold", None)
    if members is None and threshold is None:
        return {}
    if members is None or threshold is None:
        raise DeployError("--governance-members et --governance-threshold vont ensemble", 2)
    items = [m.strip() for m in members.split(",") if m.strip()]
    if not items or len(items) > 16 or any(not Web3.is_address(m) for m in items):
        raise DeployError("--governance-members : 1 à 16 adresses séparées par des virgules", 2)
    checksummed = [Web3.to_checksum_address(m) for m in items]
    if len({m.lower() for m in checksummed}) != len(checksummed):
        raise DeployError("--governance-members : adresse en double", 2)
    if not 1 <= threshold <= len(checksummed):
        raise DeployError(f"--governance-threshold : entre 1 et {len(checksummed)}", 2)
    return {"$members": checksummed, "$threshold": threshold}


def config_params(config: dict) -> set[str]:
    used = set()
    for spec in config["contracts"]:
        for value in spec.get("constructor", []):
            if value in ("$members", "$threshold"):
                used.add(value)
    return used


def run_after(w3: Web3, account, spec: dict, manifest: dict, params: dict) -> None:
    """Appels de liaison après déploiement (ex. bindRegistry) ; sautés s'ils sont déjà effectifs."""
    for step in spec.get("after", []):
        entry = manifest["contracts"][step["contract"]]
        contract = w3.eth.contract(address=Web3.to_checksum_address(entry["address"]), abi=entry["abi"])
        done = step.get("done_when")
        if done:
            want = resolve_arg(done["expect"], governance=manifest["governance"], deployed=manifest["contracts"], params=params)
            if same(getattr(contract.functions, done["function"])().call(), want):
                log(f"{step['contract']}.{step['function']} déjà effectif : aucune transaction")
                continue
        call_args = [resolve_arg(v, governance=manifest["governance"], deployed=manifest["contracts"], params=params)
                     for v in step.get("args", [])]
        tx = getattr(contract.functions, step["function"])(*call_args).build_transaction({
            "from": account.address, "nonce": w3.eth.get_transaction_count(account.address, "pending"),
            "gasPrice": w3.eth.gas_price, "chainId": w3.eth.chain_id,
        })
        try:
            tx_hash = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=RECEIPT_TIMEOUT)
        except Web3Exception as exc:
            raise DeployError(f"{step['contract']}.{step['function']} : refusée par le nœud ({type(exc).__name__})", 4) from None
        if receipt["status"] != 1:
            raise DeployError(f"{step['contract']}.{step['function']} : transaction annulée (revert)", 4)
        log(f"{step['contract']}.{step['function']} : bloc {receipt['blockNumber']}")


def run_checks(w3: Web3, config: dict, manifest: dict, params: dict | None = None) -> list[str]:
    """Smoke test de lecture : chaque contrat répond et pointe vers les bonnes références."""
    lines = []
    for spec in config["contracts"]:
        entry = manifest["contracts"][spec["name"]]
        contract = w3.eth.contract(address=Web3.to_checksum_address(entry["address"]), abi=entry["abi"])
        for chk in spec.get("checks", []):
            got = getattr(contract.functions, chk["function"])().call()
            want = resolve_arg(chk["expect"], governance=manifest["governance"], deployed=manifest["contracts"],
                               params=params)
            if not same(got, want):
                raise DeployError(f"{spec['name']}.{chk['function']}() = {got} ≠ {want}", 3)
            lines.append(f"{spec['name']}.{chk['function']}() = {got}")
    return lines


def send_deploy(w3: Web3, account, artifact: dict, args: list) -> tuple[str, dict]:
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx = factory.constructor(*args).build_transaction({
        "from": account.address, "nonce": w3.eth.get_transaction_count(account.address, "pending"),
        "gasPrice": w3.eth.gas_price, "chainId": w3.eth.chain_id,
    })
    signed = account.sign_transaction(tx)  # signature locale, la clé ne quitte pas le processus
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=RECEIPT_TIMEOUT)
    return compat.to_hex(tx_hash), receipt


# ------------------------------------------------------------------ commandes
def mock_reasons(manifest: dict) -> list[str]:
    """Un environnement préparé avec un substitut de test n'est jamais réutilisé."""
    return [f"{name} : substitut de test dans le manifeste (ancien environnement de préparation)"
            for name, entry in manifest["contracts"].items() if entry.get("mock")]


def config_mocks(config: dict) -> list[str]:
    return [c["name"] for c in config["contracts"] if c.get("mock")]


def compatibility_reasons(existing: dict, w3: Web3, *, environment: str, build_id: str, config_sha: str,
                          governance: str | None, artifacts: dict[str, dict], expected_chain_id: int) -> list[str]:
    reasons = mock_reasons(existing)
    if existing["environment"] != environment:
        reasons.append(f"environnement {existing['environment']} ≠ {environment}")
    try:
        compat.require_compatible(existing, w3, expected_chain_id=expected_chain_id)
    except compat.IncompatibleChainError as exc:
        reasons += exc.reasons
    if existing["code_version"]["build_id"] != build_id:
        reasons.append("code compilé différent de celui du manifeste (build_id)")
    if existing["code_version"]["config_sha256"] != config_sha:
        reasons.append("contracts/deploy/core.json a changé depuis le déploiement")
    if governance and existing["governance"].lower() != governance.lower():
        reasons.append("adresse de gouvernance différente")
    if not reasons:
        for name, entry in existing["contracts"].items():
            if name in artifacts and not compat.matches_artifact(w3.eth.get_code(Web3.to_checksum_address(entry["address"])),
                                                                 artifacts[name]):
                reasons.append(f"{name} : le code à l'adresse n'est pas celui de l'artefact compilé")
    return reasons


def prepare_extension(existing: dict, w3: Web3, config: dict, *, args, build_id: str, config_sha: str) -> dict:
    """US-043 : n'accepte que l'ajout de contrats en fin de configuration ; tout le reste reste un refus."""
    hard = mock_reasons(existing)
    if existing["environment"] != args.environment:
        hard.append(f"environnement {existing['environment']} ≠ {args.environment}")
    try:
        compat.require_compatible(existing, w3, expected_chain_id=args.expected_chain_id)  # code présent et inchangé
    except compat.IncompatibleChainError as exc:
        hard += exc.reasons
    if args.governance and existing["governance"].lower() != args.governance.lower():
        hard.append("adresse de gouvernance différente")
    if existing["status"] != "complete":
        hard.append("manifeste partiel : reprendre le déploiement sans --extend")
    names = [c["name"] for c in config["contracts"]]
    deployed = list(existing["contracts"])
    if names[:len(deployed)] != deployed:
        hard.append("les contrats déployés ne sont pas, dans l'ordre, le début de la configuration")
    if len(names) == len(deployed):
        hard.append("aucun contrat à ajouter")
    if hard:
        for r in hard:
            log(f"INCOMPATIBLE : {r}")
        raise DeployError("--extend refusé : aucun contrat ajouté.", 3)
    extended = {**existing, "status": "partial", "updated_at": now()}
    commit, dirty = git_version()
    extended["code_version"] = {**existing["code_version"], "build_id": build_id, "config_sha256": config_sha,
                                "git_commit": commit, "git_dirty": dirty}
    return extended


def cmd_deploy(args) -> int:
    config_path = Path(args.config)
    config, config_sha = load_config(config_path)
    mocks = config_mocks(config)
    if mocks:
        raise DeployError(f"{', '.join(mocks)} : substitut de test déclaré dans {config_path.name} ; "
                          "seuls les vrais contrats du socle sont déployables.", 2)
    if not args.skip_compile:
        compile_contracts()
    params = governance_params(args)
    needed = config_params(config)
    if needed and not params:
        raise DeployError(f"{config_path.name} exige --governance-members et --governance-threshold", 2)
    if params and not needed:
        raise DeployError(f"--governance-members/--governance-threshold sans effet avec {config_path.name}", 2)
    if params and args.governance:
        raise DeployError("--governance est incompatible avec une gouvernance multi-signatures", 2)
    artifacts = {c["name"]: load_artifact(c["artifact"]) for c in config["contracts"]}
    build_id = check_build(config, artifacts)
    commit, dirty = git_version()

    w3 = connect(args.rpc)
    identity = compat.chain_identity(w3)
    if identity.chain_id != args.expected_chain_id:
        raise DeployError(f"chain_id {identity.chain_id} ≠ {args.expected_chain_id} attendu : aucun déploiement", 3)

    manifest_path = Path(args.manifest)
    existing = None
    if manifest_path.exists():
        try:
            existing = mf.load(manifest_path)
            reasons = compatibility_reasons(existing, w3, environment=args.environment, build_id=build_id,
                                            config_sha=config_sha, governance=args.governance, artifacts=artifacts,
                                            expected_chain_id=args.expected_chain_id)
        except mf.ManifestError as exc:
            reasons = [str(exc)]
        if reasons and getattr(args, "extend", False) and not args.reset:
            existing = prepare_extension(existing, w3, config, args=args, build_id=build_id, config_sha=config_sha)
            reasons = []
            log("--extend : contrats existants conservés, ajout des contrats manquants")
        if reasons and not args.reset:
            for r in reasons:
                log(f"INCOMPATIBLE : {r}")
            raise DeployError("manifeste existant incompatible : aucun nouvel environnement créé. "
                              "--reset archive ce manifeste et redéploie (action explicite).", 3)
        if reasons or args.reset:
            archived = manifest_path.with_name(f"{manifest_path.stem}.{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.replaced.json")
            manifest_path.replace(archived)
            log(f"--reset : ancien manifeste archivé dans {archived.name}")
            existing = None
        elif existing["status"] == "complete":
            for line in run_checks(w3, config, existing):
                log(f"lecture OK : {line}")
            log(f"manifeste compatible réutilisé, aucune transaction : {manifest_path}")
            return 0
        else:
            log("manifeste partiel compatible : reprise du déploiement")

    account = load_deployer(Path(args.deployer_key_file)) if args.deployer_key_file else None
    if account is None:
        raise DeployError("--deployer-key-file requis pour déployer", 2)
    governance = Web3.to_checksum_address(args.governance or account.address)
    if existing and existing["deployer"].lower() != account.address.lower():
        raise DeployError("reprise d'un manifeste partiel avec un autre déployeur : refusée", 3)

    manifest = existing or {
        "manifest_format": mf.FORMAT, "environment": args.environment, "status": "partial",
        "chain": {"chain_id": identity.chain_id, "genesis_hash": identity.genesis_hash},
        "code_version": {"build_id": build_id, "git_commit": commit, "git_dirty": dirty, "config_sha256": config_sha,
                         "compiler": config["compiler"]},
        "deployer": account.address, "governance": governance, "created_at": now(), "updated_at": now(),
        "contracts": {},
    }
    for spec in config["contracts"]:
        name = spec["name"]
        if name in manifest["contracts"]:
            log(f"{name} déjà déployé à {manifest['contracts'][name]['address']} : conservé")
            run_after(w3, account, spec, manifest, params)  # liaison interrompue : reprise idempotente
            continue
        artifact = artifacts[name]
        ctor = [resolve_arg(v, governance=manifest["governance"], deployed=manifest["contracts"], params=params)
                for v in spec.get("constructor", [])]
        log(f"déploiement de {name}")
        try:
            tx_hash, receipt = send_deploy(w3, account, artifact, ctor)
        except Web3Exception as exc:
            raise DeployError(f"{name} : transaction refusée par le nœud ({type(exc).__name__})", 4) from None
        if receipt["status"] != 1 or not receipt.get("contractAddress"):
            raise DeployError(f"{name} : transaction de déploiement annulée (revert), tx {tx_hash}", 4)
        address = Web3.to_checksum_address(receipt["contractAddress"])
        code = w3.eth.get_code(address)
        if not compat.matches_artifact(code, artifact):
            raise DeployError(f"{name} : le code à {address} ne correspond pas à l'artefact compilé", 3)
        manifest["contracts"][name] = {
            "artifact": spec["artifact"], "address": address, "runtime_code_hash": compat.code_hash(bytes(code)),
            "deploy_tx": tx_hash, "block_number": int(receipt["blockNumber"]),
            "constructor_args": ctor, "mock": False, "abi": artifact["abi"],
        }
        if config.get("governance_contract") == name:  # US-063 : la gouvernance est ce contrat
            manifest["governance"] = address
        manifest["updated_at"] = now()
        mf.write_atomic(manifest_path, manifest)  # état partiel conservé si la suite échoue
        log(f"{name} : {address} (bloc {receipt['blockNumber']})")
        run_after(w3, account, spec, manifest, params)

    for line in run_checks(w3, config, manifest):
        log(f"lecture OK : {line}")
    manifest["status"] = "complete"
    manifest["updated_at"] = now()
    mf.write_atomic(manifest_path, manifest)
    log(f"manifeste écrit : {manifest_path}")
    return 0


def cmd_check(args) -> int:
    """Smoke test de lecture d'un manifeste existant, sans clé ni transaction."""
    config, _ = load_config(Path(args.config))
    manifest = mf.load(args.manifest)
    mocks = mock_reasons(manifest)
    if mocks:
        raise compat.IncompatibleChainError(mocks)
    missing = [c["name"] for c in config["contracts"] if c["name"] not in manifest["contracts"]]
    if missing and manifest["status"] == "complete":
        raise compat.IncompatibleChainError([f"{', '.join(missing)} absent d'un manifeste complet"])
    w3 = connect(args.rpc)
    compat.require_compatible(manifest, w3, expected_chain_id=args.expected_chain_id)
    for line in run_checks(w3, config, manifest):
        log(f"lecture OK : {line}")
    for name, entry in manifest["contracts"].items():
        log(f"{name} : {entry['address']}")
    log(f"manifeste {manifest['status']} et compatible avec la chaîne {manifest['chain']['chain_id']}")
    return 0 if manifest["status"] == "complete" else 3


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("deploy", "check"):
        s = sub.add_parser(name)
        s.add_argument("--rpc", default="http://127.0.0.1:8545")
        s.add_argument("--environment", default="besu-local")
        s.add_argument("--manifest", help="défaut : deployments/<environnement>/core-manifest.json")
        s.add_argument("--config", default=str(CONFIG))
        s.add_argument("--expected-chain-id", type=int, default=DEFAULT_CHAIN_ID)
    d = sub.choices["deploy"]
    d.add_argument("--deployer-key-file", help="clé de transaction du coordinateur (US-005), hors du dépôt")
    d.add_argument("--governance", help="adresse de gouvernance (défaut : adresse du déployeur)")
    d.add_argument("--reset", action="store_true", help="archive le manifeste existant et redéploie")
    d.add_argument("--governance-members", help="US-063 : adresses des membres votants, séparées par des virgules")
    d.add_argument("--governance-threshold", type=int, help="US-063 : nombre d'approbations requises (M sur N)")
    d.add_argument("--skip-compile", action="store_true")
    d.add_argument("--extend", action="store_true", help="US-043 : ajoute les contrats manquants sans toucher aux existants")
    return p


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(errors="replace")
    args = parser().parse_args(argv)
    args.manifest = args.manifest or str(ROOT / "deployments" / args.environment / "core-manifest.json")
    try:
        return cmd_deploy(args) if args.command == "deploy" else cmd_check(args)
    except DeployError as exc:
        log(f"REFUS : {exc}")
        return exc.code
    except compat.IncompatibleChainError as exc:
        for r in exc.reasons:
            log(f"INCOMPATIBLE : {r}")
        return 3
    except mf.ManifestError as exc:
        log(f"REFUS : {exc}")
        return 3


if __name__ == "__main__":
    t0 = time.monotonic()
    code = main()
    log(f"terminé (code {code}, {time.monotonic() - t0:.1f} s)")
    sys.exit(code)
