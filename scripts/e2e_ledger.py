"""Vérification de bout en bout de l'adaptateur de registre sur le réseau Besu QBFT local (US-013).

Prérequis : réseau `python infra/besu/scripts/besu_network.py up`, contrats compilés, répertoire
de secrets US-005 hors dépôt avec les organisations A et D (D = gouvernance / déployeur).

    python scripts/e2e_ledger.py --secrets-dir <hors dépôt> --report Docs/evidence/US-013/e2e.json

Le script déploie un socle neuf (tools/chain/deploy_core.py, manifeste temporaire : vrais
OrganizationRegistry et PublicationRegistry), puis lance l'application du service blockchain
**en processus** (pile ASGI réelle : middleware ztc_auth, jetons d'appelant Ed25519, routes) reliée
au vrai nœud Besu : instance D (gouvernance), instance A (compte de publication de A) et instance B. Le rapport ne contient ni clé ni
chemin de secret ; un contrôle final vérifie que les clés n'apparaissent dans aucune réponse,
aucun journal ni dans le rapport lui-même.
"""
from __future__ import annotations

import argparse
import io
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in ("libs/ztc_chain", "libs/ztc_auth", "services/blockchain"):
    sys.path.insert(0, str(ROOT / extra))
os.environ.setdefault("ZTC_ROLE_MATRIX_FILE", str(ROOT / "Docs" / "contracts" / "v1" / "role-matrix.v1.json"))

from eth_account import Account  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from web3 import Web3  # noqa: E402
from ztc_auth.testing import FakeCaller  # noqa: E402

from ztc_chain import compat  # noqa: E402

DEPLOY = ROOT / "tools" / "chain" / "deploy_core.py"
ORG_ID = "0x" + "d0" * 32  # organisation de l'instance testée (gouvernance D)
TX = "/internal/chain/transactions"


def bytes32() -> str:
    return "0x" + secrets.token_hex(32)


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--secrets-dir", required=True)
    p.add_argument("--report")
    args = p.parse_args()

    sec = Path(args.secrets_dir)
    key_d = sec / "D" / "private" / "transaction_private.hex"
    key_a = sec / "A" / "private" / "transaction_private.hex"
    key_b = sec / "B" / "private" / "transaction_private.hex"
    addr = {o: json.loads((sec / o / "manifest.json").read_text(encoding="utf-8"))["keys"]["transaction"]["address"]
            for o in ("A", "B", "D")}
    key_texts = [k.read_text(encoding="utf-8").strip().removeprefix("0x").lower() for k in (key_d, key_a, key_b)]

    w3 = compat.connect(args.rpc)
    work = Path(tempfile.mkdtemp(prefix="ztc-us013-"))
    manifest = work / "core-manifest.json"
    results: list[dict] = []
    nonlocal_core: dict = {}
    core = nonlocal_core  # rempli après le déploiement ; lu par publication_scenario
    blocked: list[dict] = []  # critères non vérifiables tant que les prérequis manquent (non comptés)
    exposed: list[str] = []  # tout ce qui sort : réponses HTTP, journaux

    log_buffer = io.StringIO()
    handler = logging.StreamHandler(log_buffer)
    handler.setLevel(logging.DEBUG)
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.INFO)

    def record(criterion: str, name: str, ok: bool, status: str = "réel", **observed) -> None:
        results.append({"criterion": criterion, "check": name, "ok": bool(ok), "status": status, **observed})
        print(f"[{'OK' if ok else 'ÉCHEC'}] {criterion} ({status}) {name} {json.dumps(observed, ensure_ascii=False)}")

    def nonce(who: str = "D") -> int:
        return w3.eth.get_transaction_count(Web3.to_checksum_address(addr[who]), "pending")

    def app_client(**env) -> TestClient:
        base = {"ORG_SLUG": "org-d", "ORG_ID": ORG_ID, "DATA_DIR": str(work / f"data-{uuid.uuid4().hex[:8]}"),
                "CHAIN_RPC_URL": args.rpc, "CHAIN_MANIFEST_FILE": str(manifest), "CHAIN_ID": "20261",
                "GOVERNANCE_KEY_FILE": str(key_d), "TX_KEY_FILE": str(key_a),
                "CALLER_PUBLIC_KEY_DIR": str(work / "callers"),
                "GATEWAY_PUBLIC_KEY_FILE": str(work / "absent-gateway.pub")}
        base.update(env)
        for k, v in base.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        from app import main as service

        return TestClient(service.create_app())

    def post(client, caller, body, key=None):
        headers = {"Idempotency-Key": key or str(uuid.uuid4())}
        if caller is not None:
            headers.update(caller.headers("blockchain"))
        r = client.post(TX, json=body, headers=headers)
        exposed.append(r.text)
        return r

    def get(client, caller, operation_id):
        r = client.get(f"{TX}/{operation_id}", headers=caller.headers("blockchain"))
        exposed.append(r.text)
        return r

    def wait_final(client, caller, operation_id, timeout=30.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            task = get(client, caller, operation_id).json()
            if task["state"] in ("confirmed", "reverted", "failed"):
                return task
            time.sleep(0.5)
        return task

    def publication_scenario(org_a: str, org_b: str) -> None:
        """Commandes publish / withdraw / assess signées par le compte de publication de A (US-011 livré)."""
        pubs = w3.eth.contract(address=Web3.to_checksum_address(core["contracts"]["PublicationRegistry"]["address"]),
                               abi=core["contracts"]["PublicationRegistry"]["abi"])
        # Un répertoire de clés d'appelant par instance : chaque organisation a ses propres services.
        env_a = {"ORG_SLUG": "org-a", "ORG_ID": org_a, "GOVERNANCE_KEY_FILE": None, "TX_KEY_FILE": str(key_a),
                 "CALLER_PUBLIC_KEY_DIR": str(work / "callers-a")}
        sharing_a = FakeCaller(work / "callers-a", "org-a", "sharing")
        admin_a = FakeCaller(work / "callers-a", "org-a", "admin")
        cti_a = FakeCaller(work / "callers-a", "org-a", "cti")

        def publish(pid, version=1, previous=None, digest=None, recipients=None):
            return {"action": "publish", "publication_id": pid, "version": version, "previous_version": previous,
                    "ciphertext_hash": digest or bytes32(), "recipients": recipients or [org_b]}

        with app_client(**env_a) as ca:
            # ---------------------------------------------------------- CA1 : publication signée par A
            pid, digest = bytes32(), bytes32()
            na = nonce("A")
            r = post(ca, sharing_a, publish(pid, digest=digest))
            first = r.json()
            final = wait_final(ca, sharing_a, first["operation_id"])
            tx = w3.eth.get_transaction(final["tx_hash"]) if final.get("tx_hash") else {}
            version = pubs.functions.getVersion(bytes.fromhex(pid[2:]), 1).call() if final["state"] == "confirmed" else None
            record("CA1", "publish signée par A (instance A, service:sharing) confirmée avec l'adresse de A comme auteur",
                   r.status_code == 202 and final["state"] == "confirmed" and tx.get("from") == addr["A"]
                   and Account.recover_transaction(w3.eth.get_raw_transaction(final["tx_hash"])) == addr["A"]
                   and version[1] == addr["A"] and "0x" + version[0].hex() == org_a
                   and "0x" + version[2].hex() == digest and ["0x" + x.hex() for x in version[6]] == [org_b]
                   and nonce("A") - na == 1,
                   http=r.status_code, state=final["state"], tx_hash=final.get("tx_hash"), tx_from=tx.get("from"),
                   author_account=version[1] if version else None,
                   author_org_is_a=bool(version) and "0x" + version[0].hex() == org_a, block=final.get("block_number"))
            record("CA3", "publish : réponse immédiate submitted, jamais confirmée avant le reçu",
                   first["state"] == "submitted" and "confirmed_at" not in first and "block_number" not in first,
                   immediate=first["state"])
            r2 = post(ca, sharing_a, publish(pid, 2, 1))
            v2 = wait_final(ca, sharing_a, r2.json()["operation_id"])
            record("CA1", "version suivante (publishNextVersion) confirmée, chaînée à la version 1",
                   v2["state"] == "confirmed" and pubs.functions.latestVersion(bytes.fromhex(pid[2:])).call() == 2
                   and pubs.functions.getVersion(bytes.fromhex(pid[2:]), 2).call()[4] == 1,
                   state=v2["state"], latest=pubs.functions.latestVersion(bytes.fromhex(pid[2:])).call())

            # ---------------------------------------------------------- CA2 : publications concurrentes de A
            n1 = nonce("A")
            responses: list = []

            def submit_one():
                responses.append(post(ca, sharing_a, publish(bytes32())))

            threads = [threading.Thread(target=submit_one) for _ in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            finals = [wait_final(ca, sharing_a, x.json()["operation_id"]) for x in responses]
            nonces = sorted(int(w3.eth.get_transaction(f["tx_hash"])["nonce"]) for f in finals if f.get("tx_hash"))
            record("CA2", "5 publications concurrentes signées par A : nonces distincts et consécutifs, toutes confirmées",
                   all(x.status_code == 202 for x in responses) and all(f["state"] == "confirmed" for f in finals)
                   and nonces == list(range(n1, n1 + 5)) and nonce("A") - n1 == 5,
                   nonces=nonces, states=sorted({f["state"] for f in finals}))

            # ---------------------------------------------------------- CA3 : revert réel d'une publication
            dup, pair = bytes32(), []

            def submit_dup():
                pair.append(post(ca, sharing_a, publish(dup)))

            dup_threads = [threading.Thread(target=submit_dup) for _ in range(2)]
            for t in dup_threads:
                t.start()
            for t in dup_threads:
                t.join()
            outcome = sorted((wait_final(ca, sharing_a, x.json()["operation_id"]) for x in pair), key=lambda t: t["state"])
            loser = next((t for t in outcome if t["state"] != "confirmed"), {})
            record("CA3", "même publication v1 envoyée deux fois en parallèle : une confirmée, l'autre jamais confirmée",
                   [t["state"] for t in outcome].count("confirmed") == 1 and loser.get("state") in ("reverted", "failed")
                   and "confirmed_at" not in loser and "PublicationAlreadyExists" in loser.get("revert_reason", ""),
                   states=[t["state"] for t in outcome], reason=loser.get("revert_reason"),
                   on_chain_revert=loser.get("state") == "reverted")
            if loser.get("state") == "reverted":
                rc = w3.eth.get_transaction_receipt(loser["tx_hash"])
                record("CA3", "publication : reçu de statut 0 lu sur la chaîne → reverted", rc["status"] == 0,
                       block=rc["blockNumber"])
            n3 = nonce("A")
            r = post(ca, sharing_a, publish(pid))
            record("CA3", "publication déjà existante détectée à la simulation : failed, aucune transaction",
                   r.status_code == 202 and r.json()["state"] == "failed" and "tx_hash" not in r.json()
                   and r.json().get("revert_reason") == "revert : PublicationAlreadyExists" and nonce("A") == n3,
                   state=r.json()["state"], reason=r.json().get("revert_reason"))

            # ---------------------------------------------------------- retrait et évaluation
            n4 = nonce("A")
            old = post(ca, sharing_a, {"action": "withdraw", "publication_id": pid, "version": 1})
            record("CA4", "retrait d'une ancienne version (1 alors que 2 existe) : 409 avant envoi",
                   old.status_code == 409 and old.json()["code"] == "CONFLICT" and nonce("A") == n4, http=old.status_code)
            w = wait_final(ca, sharing_a, post(ca, sharing_a, {"action": "withdraw", "publication_id": pid,
                                                               "version": 2}).json()["operation_id"])
            record("CA1", "withdraw signée par A confirmée : publication retirée, preuves conservées",
                   w["state"] == "confirmed" and pubs.functions.publicationStatus(bytes.fromhex(pid[2:])).call() == 2
                   and pubs.functions.getVersion(bytes.fromhex(pid[2:]), 1).call()[1] == addr["A"]
                   and w3.eth.get_transaction(w["tx_hash"])["from"] == addr["A"],
                   state=w["state"], registry_status=pubs.functions.publicationStatus(bytes.fromhex(pid[2:])).call())
            n5 = nonce("A")
            r = post(ca, sharing_a, {"action": "assess", "publication_id": dup, "version": 1, "verdict": "confirmed",
                                     "confidence": 80, "justification_sha256": bytes32()})
            blocked.append({"criterion": "commandes", "check": "assess : aucune fonction d'évaluation dans PublicationRegistry (US-011)",
                            "status": "bloqué", "observed": {"http": r.status_code, "code": r.json().get("code"),
                                                             "transactions": nonce("A") - n5}})
            print(f"[BLOQUÉ] assess : HTTP {r.status_code} {r.json().get('code')}, transactions {nonce('A') - n5}")
            record("CA4", "assess refusée explicitement avant envoi (fonction absente d'US-011)",
                   r.status_code == 503 and "évaluation" in r.json().get("detail", "") and nonce("A") == n5, http=r.status_code)

            # ---------------------------------------------------------- CA4 : refus avant envoi
            n6 = nonce("A")
            codes = {"administration_non_habilitee": post(ca, admin_a, publish(bytes32())).status_code,
                     "appelant_non_autorise": post(ca, cti_a, publish(bytes32())).status_code,
                     "sans_jeton": post(ca, None, publish(bytes32())).status_code,
                     "versions_incoherentes": post(ca, sharing_a, publish(bytes32(), 2, None)).status_code}
            record("CA4", "publication : appelant non habilité, inconnu, sans jeton ou commande incohérente → refus avant envoi",
                   codes == {"administration_non_habilitee": 403, "appelant_non_autorise": 401, "sans_jeton": 401,
                             "versions_incoherentes": 422} and nonce("A") == n6, codes=codes, transactions=nonce("A") - n6)
        sharing_b = FakeCaller(work / "callers-b", "org-b", "sharing")
        with app_client(ORG_SLUG="org-b", ORG_ID=org_b, GOVERNANCE_KEY_FILE=None, TX_KEY_FILE=str(key_b),
                        CALLER_PUBLIC_KEY_DIR=str(work / "callers-b")) as cb:
            nb = nonce("B")
            r = post(cb, sharing_b, publish(dup, 2, 1))
            record("CA4", "compte de B (membre actif, non auteur) : nouvelle version de la publication de A refusée à la simulation",
                   r.status_code == 202 and r.json()["state"] == "failed" and "tx_hash" not in r.json()
                   and r.json().get("revert_reason") == "revert : NotPublicationAuthor" and nonce("B") == nb,
                   state=r.json()["state"], reason=r.json().get("revert_reason"), transactions=nonce("B") - nb)
        n7 = nonce("A")
        with app_client(**{**env_a, "TX_KEY_FILE": None}) as ca:
            r = post(ca, sharing_a, publish(bytes32()))
        record("CA4", "instance A sans clé de transaction : publication refusée avant envoi",
               r.status_code == 403 and r.json()["code"] == "ROLE_FORBIDDEN" and nonce("A") == n7, http=r.status_code)
        with app_client(**{**env_a, "CHAIN_ID": "1337"}) as ca:
            r = post(ca, sharing_a, publish(bytes32()))
        record("CA4", "publication avec chain_id attendu ≠ chaîne (1337 vs 20261) : refus avant envoi",
               r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE" and nonce("A") == n7, http=r.status_code)

    try:
        # ------------------------------------------------------------------ socle neuf (US-012)
        out = subprocess.run([sys.executable, str(DEPLOY), "deploy", "--rpc", args.rpc, "--manifest", str(manifest),
                              "--deployer-key-file", str(key_d), "--governance", addr["D"],
                              "--skip-compile"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if out.returncode != 0:
            print(out.stdout, out.stderr)
            raise SystemExit("déploiement du socle impossible")
        nonlocal_core.update(json.loads(manifest.read_text(encoding="utf-8")))
        core = nonlocal_core
        registry = w3.eth.contract(address=Web3.to_checksum_address(core["contracts"]["OrganizationRegistry"]["address"]),
                                   abi=core["contracts"]["OrganizationRegistry"]["abi"])
        admin = FakeCaller(work / "callers", "org-d", "admin")
        sharing = FakeCaller(work / "callers", "org-d", "sharing")
        intruder = FakeCaller(work / "callers", "org-d", "cti")  # clé déposée, appelant non autorisé

        with app_client() as client:
            # ---------------------------------------------------------- CA1 : signature locale, auteur
            org_a = bytes32()
            n0 = nonce()
            r = post(client, admin, {"action": "register_org", "org_id": org_a, "account": addr["A"]})
            first = r.json()
            pending_view = get(client, admin, first["operation_id"]).json() if first.get("state") == "submitted" else first
            final = wait_final(client, admin, first["operation_id"])
            tx = w3.eth.get_transaction(final["tx_hash"])
            receipt = w3.eth.get_transaction_receipt(final["tx_hash"])
            publisher, status = registry.functions.getOrganization(bytes.fromhex(org_a[2:])).call()
            record("CA1", "commande signée par D (gouvernance) confirmée avec D comme auteur",
                   r.status_code == 202 and final["state"] == "confirmed" and tx["from"] == addr["D"]
                   and receipt["status"] == 1 and publisher == addr["A"] and nonce() - n0 == 1,
                   http=r.status_code, state=final["state"], tx_hash=final["tx_hash"], tx_from=tx["from"],
                   block=final.get("block_number"), registered_publisher=publisher)
            accounts = w3.eth.accounts
            record("CA1", "signature locale : le nœud ne détient aucun compte, la transaction brute est signée par le service",
                   accounts == [] and int(tx["v"]) in (0, 1, 27, 28, 20261 * 2 + 35, 20261 * 2 + 36)
                   and Account.recover_transaction(w3.eth.get_raw_transaction(final["tx_hash"])) == addr["D"],
                   node_accounts=len(accounts))
            org_b = bytes32()
            reg_b = wait_final(client, admin, post(client, admin, {"action": "register_org", "org_id": org_b,
                                                                   "account": addr["B"]}).json()["operation_id"])
            if reg_b["state"] != "confirmed":
                raise SystemExit("enregistrement de l'organisation B impossible : scénario interrompu")
            publication_scenario(org_a, org_b)

            # ---------------------------------------------------------- CA3 : en attente jamais confirmée
            record("CA3", "réponse immédiate : état submitted, sans date de confirmation",
                   first["state"] == "submitted" and "confirmed_at" not in first and "block_number" not in first
                   and pending_view["state"] in ("submitted", "confirmed")
                   and ("confirmed_at" not in pending_view or pending_view["state"] == "confirmed"),
                   immediate=first["state"], second_read=pending_view["state"])

            # ---------------------------------------------------------- CA2 : nonces concurrents
            n1 = nonce()
            responses: list = []

            def submit_one():
                responses.append(post(client, admin, {"action": "register_org", "org_id": bytes32(),
                                                      "account": Account.create().address}))

            threads = [threading.Thread(target=submit_one) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            finals = [wait_final(client, admin, x.json()["operation_id"]) for x in responses]
            nonces = sorted(int(w3.eth.get_transaction(f["tx_hash"])["nonce"]) for f in finals if f.get("tx_hash"))
            record("CA2", "6 commandes concurrentes : nonces distincts et consécutifs, toutes confirmées",
                   all(x.status_code == 202 for x in responses) and all(f["state"] == "confirmed" for f in finals)
                   and nonces == list(range(n1, n1 + 6)) and nonce() - n1 == 6,
                   nonces=nonces, states=sorted({f["state"] for f in finals}))

            # ---------------------------------------------------------- CA3 : revert réel sur la chaîne
            dup_org = bytes32()
            n2 = nonce()
            pair: list = []

            def submit_dup():
                pair.append(post(client, admin, {"action": "register_org", "org_id": dup_org,
                                                 "account": Account.create().address}))

            dup = [threading.Thread(target=submit_dup) for _ in range(2)]
            for t in dup:
                t.start()
            for t in dup:
                t.join()
            outcome = sorted((wait_final(client, admin, x.json()["operation_id"]) for x in pair), key=lambda t: t["state"])
            states = [t["state"] for t in outcome]
            loser = next((t for t in outcome if t["state"] != "confirmed"), {})
            record("CA3", "même organisation enregistrée deux fois en parallèle : une confirmée, l'autre jamais confirmée",
                   states.count("confirmed") == 1 and loser.get("state") in ("reverted", "failed")
                   and "confirmed_at" not in loser and "OrganizationAlreadyRegistered" in loser.get("revert_reason", ""),
                   states=states, reason=loser.get("revert_reason"), transactions=nonce() - n2,
                   on_chain_revert=loser.get("state") == "reverted")
            if loser.get("state") == "reverted":
                rc = w3.eth.get_transaction_receipt(loser["tx_hash"])
                record("CA3", "reçu de statut 0 lu sur la chaîne → reverted", rc["status"] == 0, block=rc["blockNumber"])

            n3 = nonce()
            r = post(client, admin, {"action": "register_org", "org_id": org_a, "account": Account.create().address})
            record("CA3", "revert détecté à la simulation : failed, aucune transaction envoyée",
                   r.status_code == 202 and r.json()["state"] == "failed" and "tx_hash" not in r.json()
                   and r.json().get("revert_reason") == "revert : OrganizationAlreadyRegistered" and nonce() == n3,
                   state=r.json()["state"], reason=r.json().get("revert_reason"), transactions=nonce() - n3)

            # ---------------------------------------------------------- idempotence
            key = str(uuid.uuid4())
            body = {"action": "suspend_org", "org_id": org_a}
            n4 = nonce()
            a, b = post(client, admin, body, key), post(client, admin, body, key)
            c = post(client, admin, {"action": "suspend_org", "org_id": bytes32()}, key)
            record("CA2", "reprise avec le même operation_id : une seule transaction ; corps différent → 409",
                   a.status_code == b.status_code == 202 and a.json()["tx_hash"] == b.json()["tx_hash"]
                   and c.status_code == 409 and c.json()["code"] == "IDEMPOTENCY_CONFLICT" and nonce() - n4 == 1,
                   transactions=nonce() - n4, conflict=c.status_code)
            wait_final(client, admin, key)

            # ---------------------------------------------------------- CA4 : appelant
            n5 = nonce()
            body = {"action": "reactivate_org", "org_id": org_a}
            codes = {"sans_jeton": post(client, None, body).status_code,
                     "appelant_non_autorise": post(client, intruder, body).status_code,
                     "service_non_habilite": post(client, sharing, body).status_code}
            forged = admin.raw_token("blockchain", key=sharing.key)
            r = client.post(TX, json=body, headers={"Authorization": f"Bearer {forged}", "Idempotency-Key": str(uuid.uuid4())})
            exposed.append(r.text)
            codes["jeton_falsifie"] = r.status_code
            record("CA4", "appelant absent, inconnu, falsifié ou non habilité : refus avant envoi",
                   codes == {"sans_jeton": 401, "appelant_non_autorise": 401, "service_non_habilite": 403,
                             "jeton_falsifie": 401} and nonce() == n5, codes=codes, transactions=nonce() - n5)

        # -------------------------------------------------------------- CA4 : clé absente
        n6 = nonce()
        with app_client(GOVERNANCE_KEY_FILE=None) as client:
            r = post(client, admin, {"action": "reactivate_org", "org_id": org_a})
        record("CA4", "instance sans clé de gouvernance : refus avant envoi",
               r.status_code == 403 and nonce() == n6, http=r.status_code, code=r.json().get("code"))
        try:
            app_client(GOVERNANCE_KEY_FILE=str(work / "absente.hex"))
            started = True
        except Exception as exc:  # noqa: BLE001
            started, message = False, str(exc)
        record("CA4", "chemin de clé configuré mais fichier absent : le service refuse de démarrer",
               not started and "absente" in message, message=message if not started else None)

        # -------------------------------------------------------------- CA4 : mauvais chain_id
        with app_client(CHAIN_ID="1337") as client:
            r = post(client, admin, {"action": "reactivate_org", "org_id": org_a})
        record("CA4", "chain_id attendu ≠ chaîne (1337 vs 20261) : refus avant envoi",
               r.status_code == 503 and r.json()["code"] == "CHAIN_UNREACHABLE" and nonce() == n6,
               http=r.status_code, detail=r.json().get("detail"))

        bad = json.loads(manifest.read_text(encoding="utf-8"))
        bad["chain"]["genesis_hash"] = "0x" + "00" * 32
        bad_path = work / "bad-manifest.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        with app_client(CHAIN_MANIFEST_FILE=str(bad_path)) as client:
            r = post(client, admin, {"action": "reactivate_org", "org_id": org_a})
        record("CA4", "manifeste d'une autre chaîne (genesis différent) : refus avant envoi",
               r.status_code == 503 and nonce() == n6, http=r.status_code, detail=r.json().get("detail"))

        # -------------------------------------------------------------- aucune fuite
        report_preview = json.dumps(results, ensure_ascii=False)
        haystack = ("\n".join(exposed) + log_buffer.getvalue() + report_preview).lower()
        record("CA4", "aucune clé privée dans les réponses, les journaux ou le rapport",
               not any(k in haystack for k in key_texts), scanned_chars=len(haystack))
    finally:
        logging.getLogger().removeHandler(handler)
        shutil.rmtree(work, ignore_errors=True)

    ok = all(r["ok"] for r in results)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump({"story": "US-013",
                       "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                       "rpc": args.rpc, "chain_id": core["chain"]["chain_id"],
                       "accounts": {"governance_D": addr["D"], "publisher_A": addr["A"], "publisher_B": addr["B"]},
                       "note": "Aucune clé ni chemin de secret ; adresses publiques uniquement. Application lancée en "
                               "processus (pile ASGI réelle) contre le nœud Besu réel. Socle réel : OrganizationRegistry "
                               "(US-007) et PublicationRegistry (US-011).",
                       "passed": sum(r["ok"] for r in results), "total": len(results), "results": results,
                       "blocked": blocked},
                      f, ensure_ascii=False, indent=2)
            f.write("\n")
    print(f"{sum(r['ok'] for r in results)}/{len(results)} contrôles réussis")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
