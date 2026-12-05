#!/usr/bin/env python3
"""Pilotage du réseau privé Besu QBFT à quatre validateurs (SCRUM-12 / US-003).

Commandes :
  generate       génère genesis, clés de nœud A-D et liste d'autorisation (dans ../generated)
  up / down      démarre / arrête les quatre nœuds (down conserve les données sauf --volumes)
  smoke-network  vérifie chain_id, pairs, progression des blocs, validateurs et une transaction à gas nul
  rogue-test     montre qu'un nœud au genesis incompatible ne rejoint pas le consortium
  restart-test   redémarre le réseau et vérifie que la chaîne et les données sont conservées

Aucune clé privée n'est affichée ni écrite hors de ../generated (ignoré par git).
"""
from __future__ import annotations

import argparse
import json
import re
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BESU_DIR = Path(__file__).resolve().parent.parent
CONFIG_FILE = BESU_DIR / "config" / "qbft-config.json"
COMPOSE_FILE = BESU_DIR / "docker-compose.yml"
GENERATED = BESU_DIR / "generated"
NETWORK_ENV = GENERATED / "network.env"
NETWORK_JSON = GENERATED / "network.json"

BESU_VERSION = os.environ.get("BESU_VERSION", "26.10.2")
BESU_IMAGE = f"hyperledger/besu:{BESU_VERSION}"
NODES = ["node-a", "node-b", "node-c", "node-d"]
NODE_IPS = {n: f"172.30.40.{11 + i}" for i, n in enumerate(NODES)}
RPC_PORTS = {n: int(os.environ.get(f"{n.upper().replace('-', '_')}_RPC_PORT", 8545 + i)) for i, n in enumerate(NODES)}
P2P_PORT = 30303
DOCKER_NETWORK = "ztc-besu-net"
ROGUE_CONTAINER = "ztc-besu-rogue"
ROGUE_IP = "172.30.40.99"
ROGUE_RPC_PORT = int(os.environ.get("ROGUE_RPC_PORT", 8599))


# --------------------------------------------------------------------------- utilitaires

def log(msg: str) -> None:
    print(msg, flush=True)


def fail(msg: str) -> None:
    print(f"ECHEC : {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def run(cmd: list[str], check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, check=False, text=True, encoding="utf-8", errors="replace",
                         stdout=subprocess.PIPE if capture else None,
                         stderr=subprocess.STDOUT if capture else None)
    if check and res.returncode != 0:
        if capture and res.stdout:
            print(res.stdout[-3000:], file=sys.stderr)
        fail(f"commande en erreur ({res.returncode}) : {' '.join(cmd[:4])} …")
    return res


def compose(*args: str) -> None:
    if not NETWORK_ENV.exists():
        fail("réseau non généré : lancer d'abord `besu_network.py generate`")
    run(["docker", "compose", "-f", str(COMPOSE_FILE), "--env-file", str(NETWORK_ENV), *args])


def rpc(url: str, method: str, params: list | None = None, timeout: float = 5.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read())
    if "error" in payload:
        raise RuntimeError(f"{method}: {payload['error']}")
    return payload["result"]


def node_url(node: str) -> str:
    return f"http://127.0.0.1:{RPC_PORTS[node]}"


def enode(pubkey_hex: str, ip: str) -> str:
    return f"enode://{pubkey_hex.removeprefix('0x').lower()}@{ip}:{P2P_PORT}"


def load_network() -> dict:
    if not NETWORK_JSON.exists():
        fail("réseau non généré : lancer d'abord `besu_network.py generate`")
    return json.loads(NETWORK_JSON.read_text(encoding="utf-8"))


def wait_rpc(nodes: list[str], timeout: float = 120) -> None:
    deadline = time.time() + timeout
    pending = set(nodes)
    while pending and time.time() < deadline:
        for n in list(pending):
            try:
                rpc(node_url(n), "eth_blockNumber", timeout=2)
                pending.discard(n)
            except (urllib.error.URLError, ConnectionError, OSError, RuntimeError):
                pass
        if pending:
            time.sleep(2)
    if pending:
        fail(f"JSON-RPC injoignable sur {sorted(pending)} après {timeout}s")


def besu_generate(config: Path, out_dir: Path) -> list[Path]:
    """Lance `besu operator generate-blockchain-config` dans un conteneur jetable."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    # Besu refuse d'écrire dans un dossier de sortie situé sur un montage de l'hôte
    # (« Output directory already exists » sous Docker Desktop) : on génère dans le
    # conteneur puis on copie le résultat.
    script = (f"/opt/besu/bin/besu operator generate-blockchain-config --config-file=/cfg/{config.name} "
              "--to=/tmp/networkFiles --private-key-file-name=key && cp -r /tmp/networkFiles /out/")
    run(["docker", "run", "--rm", "--entrypoint", "/bin/sh",
         "-v", f"{config.parent}:/cfg:ro",
         "-v", f"{out_dir}:/out",
         BESU_IMAGE, "-c", script],
        capture=True)
    keys_dir = out_dir / "networkFiles" / "keys"
    return sorted(p for p in keys_dir.iterdir() if p.is_dir())


# --------------------------------------------------------------------------- commandes

def cmd_generate(args) -> None:
    if GENERATED.exists() and not args.force:
        fail(f"{GENERATED} existe déjà ; utiliser --force pour régénérer (les volumes de données devront être supprimés)")
    log(f"Génération avec {BESU_IMAGE} à partir de {CONFIG_FILE.name} ...")
    tmp = GENERATED.parent / "generated.tmp"
    key_dirs = besu_generate(CONFIG_FILE, tmp)
    if len(key_dirs) != len(NODES):
        fail(f"{len(key_dirs)} clés générées au lieu de {len(NODES)}")

    if GENERATED.exists():
        shutil.rmtree(GENERATED)
    (GENERATED / "nodes").mkdir(parents=True)
    shutil.copy(tmp / "networkFiles" / "genesis.json", GENERATED / "genesis.json")

    network = {"besu_image": BESU_IMAGE,
               "chain_id": json.loads(CONFIG_FILE.read_text())["genesis"]["config"]["chainId"],
               "nodes": {}}
    for node, kdir in zip(NODES, key_dirs):
        dest = GENERATED / "nodes" / node
        dest.mkdir()
        shutil.copy(kdir / "key", dest / "key")
        shutil.copy(kdir / "key.pub", dest / "key.pub")
        pub = (kdir / "key.pub").read_text().strip()
        network["nodes"][node] = {"validator_address": kdir.name.lower(),
                                  "enode": enode(pub, NODE_IPS[node]),
                                  "rpc": node_url(node)}
    shutil.rmtree(tmp)

    allow = ",\n  ".join(f'"{v["enode"]}"' for v in network["nodes"].values())
    (GENERATED / "permissions_config.toml").write_text(f"nodes-allowlist=[\n  {allow}\n]\n", encoding="utf-8")
    NETWORK_JSON.write_text(json.dumps(network, indent=2), encoding="utf-8")
    NETWORK_ENV.write_text(f"BESU_VERSION={BESU_VERSION}\nBOOTNODE_ENODE={network['nodes']['node-a']['enode']}\n",
                           encoding="utf-8")
    log(f"OK : chain_id={network['chain_id']}, 4 validateurs :")
    for n, v in network["nodes"].items():
        log(f"  {n}  {v['validator_address']}")
    log(f"Fichiers dans {GENERATED} (ignoré par git, contient les clés privées des nœuds).")


def cmd_up(args) -> None:
    compose("up", "-d")
    wait_rpc(NODES)
    log("Les quatre nœuds répondent en JSON-RPC (127.0.0.1 uniquement).")


def cmd_down(args) -> None:
    run(["docker", "rm", "-f", ROGUE_CONTAINER], check=False, capture=True)
    compose("down", *(["--volumes"] if args.volumes else []))


def check_network(require_tx: bool = True) -> dict:
    """Vérifications de SCRUM-12. Retourne un relevé (sans aucune donnée secrète)."""
    network = load_network()
    expected_validators = sorted(v["validator_address"] for v in network["nodes"].values())
    expected_chain = network["chain_id"]
    wait_rpc(NODES)
    report = {"chain_id": expected_chain, "expected_validators": expected_validators, "nodes": {}}

    # chain_id, pairs, genesis commun
    genesis_hashes = set()
    for n in NODES:
        url = node_url(n)
        chain_id = int(rpc(url, "eth_chainId"), 16)
        deadline = time.time() + 60
        while True:
            peers = int(rpc(url, "net_peerCount"), 16)
            if peers >= len(NODES) - 1 or time.time() > deadline:
                break
            time.sleep(2)
        genesis = rpc(url, "eth_getBlockByNumber", ["0x0", False])["hash"]
        genesis_hashes.add(genesis)
        report["nodes"][n] = {"chain_id": chain_id, "peers": peers, "genesis": genesis}
        if chain_id != expected_chain:
            fail(f"{n} : chain_id {chain_id} ≠ {expected_chain}")
        if peers != len(NODES) - 1:
            fail(f"{n} : {peers} pairs au lieu de {len(NODES) - 1}")
    if len(genesis_hashes) != 1:
        fail(f"genesis différents entre nœuds : {genesis_hashes}")
    log(f"[OK] chain_id={expected_chain} sur les 4 nœuds, genesis commun, 3 pairs chacun")

    # progression des blocs
    start = {n: int(rpc(node_url(n), "eth_blockNumber"), 16) for n in NODES}
    time.sleep(8)
    end = {n: int(rpc(node_url(n), "eth_blockNumber"), 16) for n in NODES}
    for n in NODES:
        if end[n] <= start[n]:
            fail(f"{n} : pas de nouveau bloc ({start[n]} -> {end[n]})")
        report["nodes"][n]["block"] = end[n]
    if max(end.values()) - min(end.values()) > 2:
        fail(f"nœuds désynchronisés : {end}")
    log(f"[OK] les blocs avancent : {start} -> {end}")

    # même bloc récent sur tous les nœuds
    probe = hex(min(end.values()))
    hashes = {rpc(node_url(n), "eth_getBlockByNumber", [probe, False])["hash"] for n in NODES}
    if len(hashes) != 1:
        fail(f"bloc {int(probe, 16)} différent selon les nœuds : fork")
    log(f"[OK] bloc {int(probe, 16)} identique sur les 4 nœuds (même chaîne)")

    # validateurs
    for n in NODES:
        vals = sorted(v.lower() for v in rpc(node_url(n), "qbft_getValidatorsByBlockNumber", ["latest"]))
        if vals != expected_validators:
            fail(f"{n} : validateurs {vals} ≠ attendus {expected_validators}")
    report["validators"] = expected_validators
    log("[OK] 4 validateurs QBFT attendus :")
    for v in expected_validators:
        log(f"     {v}")

    if require_tx:
        report["test_transaction"] = send_zero_gas_tx(expected_chain)
    return report


def send_zero_gas_tx(chain_id: int) -> dict:
    try:
        from eth_account import Account
    except ImportError:
        fail("module eth-account manquant : pip install -r infra/besu/scripts/requirements.txt")
    # compte jetable, jamais persisté : il n'a aucun solde, la transaction ne coûte rien
    acct = Account.from_key("0x" + secrets.token_hex(32))
    url = node_url("node-b")
    nonce = int(rpc(url, "eth_getTransactionCount", [acct.address, "pending"]), 16)
    balance_before = int(rpc(url, "eth_getBalance", [acct.address, "latest"]), 16)
    tx = {"chainId": chain_id, "nonce": nonce, "to": acct.address, "value": 0,
          "gas": 21000, "gasPrice": 0, "data": b""}
    signed = acct.sign_transaction(tx)
    raw = signed.raw_transaction if hasattr(signed, "raw_transaction") else signed.rawTransaction
    tx_hash = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(raw).hex()])
    deadline = time.time() + 60
    receipt = None
    while time.time() < deadline:
        receipt = rpc(node_url("node-d"), "eth_getTransactionReceipt", [tx_hash])
        if receipt:
            break
        time.sleep(1)
    if not receipt or receipt.get("status") != "0x1":
        fail(f"transaction {tx_hash} non confirmée : {receipt}")
    balance_after = int(rpc(url, "eth_getBalance", [acct.address, "latest"]), 16)
    gas_price = int(receipt.get("effectiveGasPrice", "0x0"), 16)
    if balance_before != 0 or balance_after != 0 or gas_price != 0:
        fail(f"frais inattendus : solde {balance_before}->{balance_after}, gasPrice effectif {gas_price}")
    block = int(receipt["blockNumber"], 16)
    log(f"[OK] transaction de test {tx_hash} confirmée au bloc {block} "
        f"(envoyée à node-b, lue sur node-d), gasPrice effectif 0, compte émetteur à solde 0")
    return {"hash": tx_hash, "block": block, "effective_gas_price": gas_price, "sender_balance": 0}


def cmd_smoke(args) -> None:
    report = check_network(require_tx=not args.no_tx)
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2), encoding="utf-8")
        log(f"Relevé écrit dans {args.report}")
    log("smoke-network : SUCCÈS")


def cmd_rogue(args) -> None:
    network = load_network()
    rogue_dir = GENERATED / "rogue"
    cfg = json.loads(CONFIG_FILE.read_text())
    cfg["genesis"]["config"]["chainId"] = network["chain_id"] + 1   # configuration incompatible
    cfg["blockchain"]["nodes"]["count"] = 1
    rogue_dir.mkdir(parents=True, exist_ok=True)
    rogue_cfg = rogue_dir / "rogue-config.json"
    rogue_cfg.write_text(json.dumps(cfg), encoding="utf-8")
    key_dir = besu_generate(rogue_cfg, rogue_dir / "out")[0]
    shutil.copy(rogue_dir / "out" / "networkFiles" / "genesis.json", rogue_dir / "genesis.json")
    shutil.copy(key_dir / "key", rogue_dir / "key")
    rogue_addr = key_dir.name.lower()

    peers_before = int(rpc(node_url("node-a"), "net_peerCount"), 16)
    run(["docker", "rm", "-f", ROGUE_CONTAINER], check=False, capture=True)
    log(f"Démarrage d'un nœud intrus (chain_id {cfg['genesis']['config']['chainId']}) pointant vers node-a ...")
    run(["docker", "run", "-d", "--name", ROGUE_CONTAINER, "--network", DOCKER_NETWORK, "--ip", ROGUE_IP,
         "-p", f"127.0.0.1:{ROGUE_RPC_PORT}:8545",
         "-v", f"{rogue_dir}:/rogue:ro", BESU_IMAGE,
         "--genesis-file=/rogue/genesis.json", "--node-private-key-file=/rogue/key", "--data-path=/tmp/data",
         f"--p2p-host={ROGUE_IP}", f"--bootnodes={network['nodes']['node-a']['enode']}",
         "--rpc-http-enabled", "--rpc-http-api=ETH,NET", "--host-allowlist=*"], capture=True)
    try:
        time.sleep(args.wait)
        rogue_url = f"http://127.0.0.1:{ROGUE_RPC_PORT}"
        rogue_peers = None
        try:
            rogue_peers = int(rpc(rogue_url, "net_peerCount"), 16)
            rogue_chain = int(rpc(rogue_url, "eth_chainId"), 16)
            log(f"  chain_id annoncé par le nœud intrus : {rogue_chain}")
        except (urllib.error.URLError, OSError, RuntimeError):
            pass
        logs = re.sub(r"\x1b\[[0-9;]*m", "",
                      run(["docker", "logs", ROGUE_CONTAINER], check=False, capture=True).stdout)
        peers_after = int(rpc(node_url("node-a"), "net_peerCount"), 16)
        vals = [v.lower() for v in rpc(node_url("node-a"), "qbft_getValidatorsByBlockNumber", ["latest"])]
        log(f"  pairs de node-a avant/après : {peers_before}/{peers_after}")
        log(f"  pairs du nœud intrus : {rogue_peers if rogue_peers is not None else 'RPC indisponible'}")
        if peers_after != len(NODES) - 1:
            fail("le nombre de pairs du consortium a changé : le nœud intrus a été accepté")
        if rogue_peers is None:
            fail("RPC du nœud intrus injoignable : impossible de vérifier son isolement")
        if rogue_peers != 0:
            fail(f"le nœud intrus a {rogue_peers} pair(s)")
        if rogue_addr in vals:
            fail("le nœud intrus figure parmi les validateurs")
        keys = ("disconnect", "not permitted", "permission", "useless peer", "peers: 0", "0 peers")
        refusal = [l for l in logs.splitlines() if any(k in l.lower() for k in keys)]
        if refusal:
            log("  extrait des journaux du nœud intrus :")
            for line in refusal[-5:]:
                log(f"    {line.strip()[:200]}")
        log("rogue-test : SUCCÈS — le nœud incompatible n'a pas rejoint le consortium")
    finally:
        if not args.keep:
            run(["docker", "rm", "-f", ROGUE_CONTAINER], check=False, capture=True)


def cmd_restart(args) -> None:
    load_network()
    wait_rpc(NODES)
    url = node_url("node-a")
    before = int(rpc(url, "eth_blockNumber"), 16)
    block_hash = rpc(url, "eth_getBlockByNumber", [hex(before), False])["hash"]
    log(f"Avant redémarrage : bloc {before} ({block_hash[:18]}…)")
    compose("down")            # sans --volumes : les données sont conservées
    compose("up", "-d")
    wait_rpc(NODES)
    after = int(rpc(url, "eth_blockNumber"), 16)
    same = rpc(url, "eth_getBlockByNumber", [hex(before), False])
    if after < before or not same or same["hash"] != block_hash:
        fail(f"chaîne perdue après redémarrage (avant {before}, après {after})")
    log(f"Après redémarrage : bloc {after}, le bloc {before} a le même hash")
    check_network(require_tx=False)
    log("restart-test : SUCCÈS — données conservées et chaîne retrouvée")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate"); g.add_argument("--force", action="store_true"); g.set_defaults(fn=cmd_generate)
    sub.add_parser("up").set_defaults(fn=cmd_up)
    d = sub.add_parser("down"); d.add_argument("--volumes", action="store_true", help="supprime aussi les données"); d.set_defaults(fn=cmd_down)
    s = sub.add_parser("smoke-network")
    s.add_argument("--no-tx", action="store_true", help="ne pas envoyer de transaction de test")
    s.add_argument("--report", help="écrire le relevé JSON (sans secret) dans ce fichier")
    s.set_defaults(fn=cmd_smoke)
    r = sub.add_parser("rogue-test"); r.add_argument("--wait", type=int, default=30); r.add_argument("--keep", action="store_true"); r.set_defaults(fn=cmd_rogue)
    sub.add_parser("restart-test").set_defaults(fn=cmd_restart)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
