"""Observation du réseau Besu QBFT (SCRUM-72 / US-062).

- `overview()` : chain_id, hauteur et âge du dernier bloc, validateurs QBFT, pairs, prix du gaz,
  contrats du manifeste et état de l'index local ;
- `blocks(limit)` : derniers blocs (numéro, hash, horodatage, nombre de transactions, proposeur).

Règles : seules des valeurs lues sur le nœud sont renvoyées. Nœud injoignable, chaîne incompatible ou
réponse incohérente → `CHAIN_UNREACHABLE` (échec fermé, jamais de valeur par défaut). Seule exception
documentée : si l'API QBFT n'est pas ouverte sur le nœud, `validators` vaut `null` (inconnu), jamais
une liste inventée. Aucune clé, aucun contenu CTI, aucune adresse de nœud n'est exposée.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from ztc_auth import ProblemError

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
MAX_BLOCKS = 20


def _unreachable(message: str = "Nœud du registre injoignable.") -> ProblemError:
    return ProblemError("CHAIN_UNREACHABLE", message)


def _hex(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    if hasattr(value, "hex") and not isinstance(value, str):
        text = value.hex()
        return text if text.startswith("0x") else "0x" + text
    text = str(value)
    return text if text.startswith("0x") else "0x" + text


def _iso(seconds: int) -> str:
    return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat().replace("+00:00", "Z")


def _address(value) -> str:
    text = _hex(value) if not isinstance(value, str) else value
    if not ADDRESS.fullmatch(text):
        raise _unreachable("Réponse du nœud incohérente.")
    return text.lower()


class NetworkReader:
    """Lecture seule, à partir du `Ledger` (manifeste vérifié, chain_id attendu)."""

    def __init__(self, ledger, indexer=None, clock=time.time) -> None:
        self.ledger = ledger
        self.indexer = indexer
        self.clock = clock

    def _ready(self) -> dict:
        manifest = self.ledger.ensure_ready()       # CHAIN_UNREACHABLE si manifeste absent ou chaîne incompatible
        self.ledger._require_chain_id()             # CHAIN_UNREACHABLE si autre chaîne
        return manifest

    def _block(self, number):
        try:
            block = self.ledger.w3.eth.get_block(number)
            return {
                "number": int(block["number"]),
                "hash": _hex(block["hash"]),
                "timestamp": int(block["timestamp"]),
                "tx_count": len(block["transactions"]),
                "proposer": _address(block["miner"]),
            }
        except ProblemError:
            raise
        except Exception:  # noqa: BLE001 - détail réseau jamais renvoyé
            raise _unreachable() from None

    def _validators(self) -> list[str] | None:
        try:
            response = self.ledger.w3.manager.request_blocking("qbft_getValidatorsByBlockNumber", ["latest"])
        except Exception as exc:  # noqa: BLE001
            # Méthode non ouverte sur ce nœud (--rpc-http-api sans QBFT) : inconnu, pas une liste vide.
            if "method" in str(exc).lower() and ("not" in str(exc).lower() or "unsupported" in str(exc).lower()):
                return None
            raise _unreachable() from None
        if not isinstance(response, (list, tuple)):
            raise _unreachable("Réponse du nœud incohérente.")
        return sorted(_address(v) for v in response)

    def overview(self) -> dict:
        manifest = self._ready()
        eth = self.ledger.w3.eth
        latest = self._block("latest")
        try:
            peers = int(self.ledger.w3.net.peer_count)
            gas_price = int(eth.gas_price)
        except Exception:  # noqa: BLE001
            raise _unreachable() from None
        contracts = [
            {"name": name, "address": entry["address"], "deployed_at_block": entry.get("block_number"),
             "mock": bool(entry.get("mock"))}
            for name, entry in sorted(manifest.get("contracts", {}).items())
        ]
        index = None
        if self.indexer is not None:
            try:
                state = self.indexer.status()
                index = {"checkpoint": state["checkpoint"], "events": state["events"], "degraded": bool(state["degraded"])}
            except Exception:  # noqa: BLE001 - index illisible : signalé dégradé, jamais « à jour »
                index = {"checkpoint": None, "events": None, "degraded": True}
        return {
            "chain_id": self.ledger.expected_chain_id,
            "consensus": "QBFT",
            "block_number": latest["number"],
            "block_hash": latest["hash"],
            "block_time": _iso(latest["timestamp"]),
            "block_age_seconds": max(0, int(self.clock()) - latest["timestamp"]),
            "validators": self._validators(),
            "peer_count": peers,
            "gas_price_wei": str(gas_price),
            "contracts": contracts,
            "index": index,
        }

    def blocks(self, limit: int) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= MAX_BLOCKS:
            raise ProblemError("VALIDATION_FAILED", f"limit : entier de 1 à {MAX_BLOCKS}.",
                               errors=[{"pointer": "/limit", "message": f"1 à {MAX_BLOCKS}"}])
        self._ready()
        head = self._block("latest")
        items = [head]
        for number in range(head["number"] - 1, max(-1, head["number"] - limit), -1):
            items.append(self._block(number))
        return [{**b, "time": _iso(b["timestamp"])} for b in items]
