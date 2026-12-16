"""Adaptateur de registre Web3.py (SCRUM-23 / US-013).

Cycle d'une commande :
1. validation du corps et de l'appelant (service:admin pour la gouvernance, service:sharing pour
   les publications) ; reprise idempotente par operation_id ;
2. contrôles avant tout envoi : clé du compte présente, manifeste compatible (chain_id, genesis,
   code), chain_id du nœud, compte de gouvernance = governance() du registre ; pour les
   publications, cohérence version / version précédente et, pour un retrait, version = dernière
   version enregistrée ;
   - publish / withdraw : signées par le compte de publication de l'organisation (TX_KEY_FILE)
     sur le vrai PublicationRegistry (US-011) ; le contrat vérifie que ce compte est l'éditeur
     actif d'une organisation et, pour une nouvelle version ou un retrait, l'auteur ;
   - assess : refusée avant tout envoi, US-011 n'a aucune fonction d'évaluation ;
3. sous le verrou du compte signataire : simulation (estimateGas), nonce, signature **locale**,
   envoi brut ; deux soumissions d'un même compte n'utilisent jamais le même nonce ;
4. suivi : submitted tant qu'aucun reçu n'existe, confirmed (status 1) ou reverted (status 0).
   Une transaction en attente ou annulée n'est jamais présentée comme confirmée.

Les raisons d'échec sont assainies : nom d'erreur du contrat (ABI) ou libellé générique, jamais
le message brut du nœud, l'URL RPC ou une donnée signée.
"""
from __future__ import annotations

import logging
from ztc_auth.observability import trace_task
import threading
from datetime import datetime, timezone
from pathlib import Path

from eth_utils import keccak
from pydantic import ValidationError
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError, TransactionNotFound
from ztc_auth import Principal, ProblemError
from ztc_chain import compat
from ztc_chain import manifest as mf

from app.ledger import commands as cmd
from app.ledger.keys import LocalSigner
from app.ledger.store import Task, TaskExists, TxStore

log = logging.getLogger("ztc.blockchain.ledger")
REASON_MAX = 200
GAS_MARGIN = 1.25


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Ledger:
    def __init__(self, *, w3: Web3, manifest_file: Path, expected_chain_id: int, store: TxStore,
                 publisher: LocalSigner | None, governance: LocalSigner | None) -> None:
        self.w3 = w3
        self.manifest_file = manifest_file
        self.expected_chain_id = expected_chain_id
        self.store = store
        self.signers = {"publisher": publisher, "governance": governance}
        self.manifest: dict | None = None
        self._ready_lock = threading.Lock()
        self._next_nonce: dict[str, int] = {}
        self._errors: dict[str, str] = {}

    # ------------------------------------------------------------------ préparation
    def ensure_ready(self) -> dict:
        """Manifeste conforme et compatible avec la chaîne ; vérifié une fois, puis mis en cache."""
        with self._ready_lock:
            if self.manifest is not None:
                return self.manifest
            try:
                manifest = mf.load(self.manifest_file)
                compat.require_compatible(manifest, self.w3, expected_chain_id=self.expected_chain_id)
            except mf.ManifestError:
                log.warning("manifeste de déploiement absent ou non conforme")
                raise ProblemError("CHAIN_UNREACHABLE", "Manifeste de déploiement absent ou non conforme.") from None
            except compat.IncompatibleChainError as exc:
                log.warning("chaîne incompatible avec le manifeste : %s", exc)
                raise ProblemError("CHAIN_UNREACHABLE", "Chaîne incompatible avec le manifeste de déploiement.") from None
            except Exception:  # noqa: BLE001 - nœud injoignable : ne pas renvoyer le détail réseau
                raise ProblemError("CHAIN_UNREACHABLE", "Nœud du registre injoignable.") from None
            self._errors = self._error_selectors(manifest)
            self.manifest = manifest
            return manifest

    @staticmethod
    def _error_selectors(manifest: dict) -> dict[str, str]:
        selectors = {}
        for entry in manifest["contracts"].values():
            for item in entry["abi"]:
                if item.get("type") == "error":
                    signature = f"{item['name']}({','.join(i['type'] for i in item.get('inputs', []))})"
                    selectors["0x" + keccak(text=signature)[:4].hex()] = item["name"]
        return selectors

    def _contract(self, name: str):
        entry = self.ensure_ready()["contracts"].get(name)
        if entry is None or entry["mock"]:  # ancien environnement de préparation (substitut US-012)
            log.warning("%s absent du manifeste ou substitut de test : aucun envoi", name)
            raise ProblemError("CHAIN_UNREACHABLE",
                               f"{name} absent du manifeste ou substitut de test : redéployer le socle.")
        return self.w3.eth.contract(address=Web3.to_checksum_address(entry["address"]), abi=entry["abi"])

    def _require_chain_id(self) -> None:
        try:
            chain_id = int(self.w3.eth.chain_id)
        except Exception:  # noqa: BLE001
            raise ProblemError("CHAIN_UNREACHABLE", "Nœud du registre injoignable.") from None
        if chain_id != self.expected_chain_id:
            log.warning("chain_id %s ≠ %s attendu : aucun envoi", chain_id, self.expected_chain_id)
            raise ProblemError("CHAIN_UNREACHABLE", "Le nœud n'annonce pas le chain_id attendu : aucun envoi.")

    # ------------------------------------------------------------------ raisons assainies
    def _reason(self, exc: Exception | None = None, data: str | None = None) -> str:
        data = data or (getattr(exc, "data", None) if isinstance(getattr(exc, "data", None), str) else None)
        if data and data[:10].lower() in self._errors:
            return f"revert : {self._errors[data[:10].lower()]}"[:REASON_MAX]
        return "revert : transaction refusée par le contrat"

    # ------------------------------------------------------------------ soumission
    @trace_task("operation")
    def submit(self, operation_id: str, body: dict, principal: Principal) -> Task:
        try:
            command = cmd.COMMAND.validate_python(body)
        except ValidationError as exc:
            errors = [{"pointer": "/" + "/".join(str(p) for p in e["loc"]), "message": e["msg"][:200]}
                      for e in exc.errors()[:20]]
            raise ProblemError("VALIDATION_FAILED", "Commande non conforme au contrat.", errors=errors) from None
        if principal.role != cmd.ACTION_CALLERS[command.action]:
            raise ProblemError("ROLE_FORBIDDEN", "Ce service appelant n'est pas habilité pour cette commande.")
        digest = cmd.request_hash(body)
        existing = self.store.get(operation_id)
        if existing is not None:
            return self._replay(existing, digest)

        if command.action in cmd.PUBLICATION_ACTIONS:
            signer, call = self._prepare_publication(command)
        else:
            signer, call = self._prepare_governance(command)

        now = utc_now()
        task = Task(operation_id, digest, command.action, principal.role, signer.address, "pending",
                    None, None, None, None, None, now, now)
        # US-041 : une commande de publication est rattachée à sa publication pour la chronologie.
        subject = (command.publication_id, command.version) if command.action in cmd.PUBLICATION_ACTIONS else None
        try:
            self.store.insert(task, subject)
        except TaskExists:  # même operation_id soumis en parallèle
            return self._replay(self.store.get(operation_id), digest)
        return self._send(task, signer, call)

    def _prepare_governance(self, command):
        signer = self.signers["governance"]
        if signer is None:  # refus avant tout envoi : ce n'est pas l'instance de gouvernance
            raise ProblemError("ROLE_FORBIDDEN", "Aucun compte de gouvernance sur cette instance.")
        if command.action == "register_org" and command.account is None:
            raise ProblemError("VALIDATION_FAILED", "register_org exige account.",
                               errors=[{"pointer": "/account", "message": "requis pour register_org"}])
        registry = self._contract("OrganizationRegistry")
        self._require_chain_id()
        governance = str(registry.functions.governance().call()).lower()
        if governance != signer.address.lower():
            return signer, self._prepare_consortium_vote(command, signer, governance)
        method = getattr(registry.functions, cmd.ORG_ACTIONS[command.action])
        call = method(command.org_id, Web3.to_checksum_address(command.account)) if command.action == "register_org" \
            else method(command.org_id)
        return signer, call

    def _prepare_consortium_vote(self, command, signer, governance: str):
        """US-063 : registre gouverné par ConsortiumGovernance (M sur N).

        Le compte de gouvernance de l'instance est un membre votant : il appelle `support`, qui ouvre la
        proposition ou l'approuve ; l'action n'est exécutée qu'à la M-ième approbation. Une transaction
        confirmée signifie donc « vote enregistré », pas « organisation admise » : le statut effectif se
        relit dans le registre (getOrgStatus). Toute autre gouvernance reste un refus.
        """
        entry = (self.manifest or {}).get("contracts", {}).get("ConsortiumGovernance")
        if entry is None or str(entry.get("address", "")).lower() != governance:
            raise ProblemError("ROLE_FORBIDDEN", "Le compte configuré n'est pas la gouvernance du registre.")
        consortium = self._contract("ConsortiumGovernance")
        try:
            member = bool(consortium.functions.isMember(signer.address).call())
        except Exception:  # noqa: BLE001 - nœud injoignable : détail réseau non renvoyé
            raise ProblemError("CHAIN_UNREACHABLE", "Nœud du registre injoignable.") from None
        if not member:
            raise ProblemError("ROLE_FORBIDDEN", "Le compte configuré n'est pas membre de la gouvernance du consortium.")
        account = (Web3.to_checksum_address(command.account) if command.action == "register_org"
                   else "0x" + "00" * 20)
        return consortium.functions.support(cmd.CONSORTIUM_ACTIONS[command.action], command.org_id, account)

    def _prepare_publication(self, command):
        """publish / withdraw sur PublicationRegistry, signées par le compte de publication."""
        if command.action == "assess" and "AssessmentRegistry" not in (self.ensure_ready().get("contracts") or {}):
            # Socle déployé sans AssessmentRegistry (US-043) : rien à signer, rien n'est envoyé.
            raise ProblemError("CHAIN_UNREACHABLE",
                               "assess non disponible : aucun registre d'évaluation (AssessmentRegistry, US-043) "
                               "dans le manifeste ; aucun envoi.")
        signer = self.signers["publisher"]
        if signer is None:  # refus avant tout envoi : aucune clé de transaction de l'organisation
            raise ProblemError("ROLE_FORBIDDEN", "Aucun compte de publication sur cette instance.")
        if command.action == "assess":
            # L'évaluateur est déduit du compte signataire par le contrat (msg.sender), jamais du corps.
            assessments = self._contract("AssessmentRegistry")
            self._require_chain_id()
            return signer, assessments.functions.submitAssessment(
                command.publication_id, command.version, cmd.VERDICTS[command.verdict], command.confidence,
                command.justification_sha256)
        if command.action == "publish":
            cmd.check_publish_versions(command)
        registry = self._contract("PublicationRegistry")
        self._require_chain_id()
        functions = registry.functions
        if command.action == "update_recipients":
            return signer, functions.updateRecipients(command.publication_id, command.version, list(command.recipients))
        if command.action == "publish":
            recipients = list(command.recipients)
            if command.version == 1:
                return signer, functions.publishV1(command.publication_id, command.ciphertext_hash, recipients)
            return signer, functions.publishNextVersion(command.publication_id, command.previous_version,
                                                       command.ciphertext_hash, recipients)
        # Le registre retire la publication entière : seule sa dernière version peut être citée,
        # pour qu'un retrait demandé sur une ancienne version ne retire pas les suivantes à l'insu
        # de l'appelant. Publication inconnue (0) : le contrat refusera à la simulation.
        try:
            latest = int(functions.latestVersion(command.publication_id).call())
        except Exception:  # noqa: BLE001 - nœud injoignable : détail réseau non renvoyé
            raise ProblemError("CHAIN_UNREACHABLE", "Nœud du registre injoignable.") from None
        if latest and latest != command.version:
            raise ProblemError("CONFLICT",
                               f"Retrait refusé : la dernière version enregistrée est {latest}, pas {command.version} ; "
                               "le registre retire la publication entière.")
        return signer, functions.withdrawPublication(command.publication_id)

    def _replay(self, task: Task, digest: str) -> Task:
        if task.request_sha256 != digest:
            raise ProblemError("IDEMPOTENCY_CONFLICT", "Même operation_id avec un corps différent.")
        return self.refresh(task)

    @trace_task("operation", attribute="operation_id")
    def _send(self, task: Task, signer: LocalSigner, call) -> Task:
        with signer.lock:  # sérialise les soumissions de ce compte : un nonce par transaction
            try:
                gas = call.estimate_gas({"from": signer.address})
            except (ContractCustomError, ContractLogicError) as exc:
                self.store.update(task.operation_id, state="failed", revert_reason=self._reason(exc), updated_at=utc_now())
                return self.store.get(task.operation_id)
            except Exception:  # noqa: BLE001
                self.store.update(task.operation_id, state="failed", revert_reason="nœud injoignable : rien n'a été envoyé",
                                  updated_at=utc_now())
                return self.store.get(task.operation_id)
            try:
                on_chain = self.w3.eth.get_transaction_count(signer.address, "pending")
                nonce = max(on_chain, self._next_nonce.get(signer.address, 0))
                tx = call.build_transaction({"from": signer.address, "nonce": nonce, "gas": int(gas * GAS_MARGIN),
                                             "gasPrice": self.w3.eth.gas_price, "chainId": self.expected_chain_id})
                signed = signer.sign(tx)  # signature locale : la clé ne quitte pas le processus
            except Exception:  # noqa: BLE001
                self.store.update(task.operation_id, state="failed", revert_reason="préparation impossible : rien n'a été envoyé",
                                  updated_at=utc_now())
                return self.store.get(task.operation_id)
            tx_hash = compat.to_hex(signed.hash)
            self.store.update(task.operation_id, tx_hash=tx_hash, nonce=nonce, updated_at=utc_now())
            try:
                self.w3.eth.send_raw_transaction(signed.raw_transaction)
            except Exception:  # noqa: BLE001 - message du nœud non renvoyé (peut contenir des données)
                self._next_nonce.pop(signer.address, None)  # relire le nonce du nœud au prochain envoi
                self.store.update(task.operation_id, state="failed",
                                  revert_reason="envoi refusé ou incertain : état vérifié sur la chaîne",
                                  updated_at=utc_now())
                log.warning("envoi refusé operation_id=%s nonce=%s", task.operation_id, nonce)
                return self.refresh(self.store.get(task.operation_id))
            self._next_nonce[signer.address] = nonce + 1
            self.store.update(task.operation_id, state="submitted", updated_at=utc_now())
            log.info("transaction envoyée operation_id=%s action=%s compte=%s nonce=%s tx=%s",
                     task.operation_id, task.action, signer.address, nonce, tx_hash)
        return self.refresh(self.store.get(task.operation_id))

    # ------------------------------------------------------------------ suivi
    @trace_task("operation")
    def get(self, operation_id: str) -> Task:
        task = self.store.get(operation_id)
        if task is None:
            raise ProblemError("NOT_FOUND")
        return self.refresh(task)

    @trace_task("operation", attribute="operation_id")
    def refresh(self, task: Task) -> Task:
        """Lit le reçu : seul un reçu de statut 1 rend la tâche confirmée."""
        pending_send = task.state == "submitted" or (task.state == "failed" and task.tx_hash and task.block_number is None)
        if not pending_send or not task.tx_hash:
            return task
        try:
            receipt = self.w3.eth.get_transaction_receipt(task.tx_hash)
        except TransactionNotFound:
            return task  # toujours en attente : jamais présentée comme confirmée
        except Exception:  # noqa: BLE001
            return task
        block = int(receipt["blockNumber"])
        if int(receipt["status"]) == 1:
            ts = int(self.w3.eth.get_block(block)["timestamp"])
            confirmed_at = datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")
            self.store.update(task.operation_id, state="confirmed", block_number=block, confirmed_at=confirmed_at,
                              revert_reason=None, updated_at=utc_now())
        else:
            self.store.update(task.operation_id, state="reverted", block_number=block,
                              revert_reason=self._replay_reason(task.tx_hash, block), updated_at=utc_now())
        return self.store.get(task.operation_id)

    def _replay_reason(self, tx_hash: str, block: int) -> str:
        """Rejoue l'appel au bloc du reçu pour retrouver l'erreur du contrat (nom seulement)."""
        try:
            tx = self.w3.eth.get_transaction(tx_hash)
            self.w3.eth.call({"from": tx["from"], "to": tx["to"], "data": tx["input"]}, block)
        except (ContractCustomError, ContractLogicError) as exc:
            return self._reason(exc)
        except Exception:  # noqa: BLE001
            pass
        return "revert : transaction annulée par le contrat"

    def poll_once(self) -> int:
        tasks = self.store.open_tasks()
        for task in tasks:
            self.refresh(task)
        return len(tasks)
