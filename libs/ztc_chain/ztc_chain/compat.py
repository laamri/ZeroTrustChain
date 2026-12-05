"""Compatibilité entre un manifeste, le code compilé et la chaîne à laquelle on est connecté.

Utilisé par deploy-core avant toute réutilisation d'un manifeste (US-012) et par le service
blockchain au démarrage de l'adaptateur (US-013) : chain_id, bloc genesis et code présent
à chaque adresse doivent correspondre, sinon refus explicite.
"""
from __future__ import annotations

from dataclasses import dataclass

from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware


class IncompatibleChainError(RuntimeError):
    """La chaîne ou le code déployé ne correspond pas au manifeste : refus explicite."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("; ".join(reasons))


@dataclass(frozen=True)
class ChainIdentity:
    chain_id: int
    genesis_hash: str


def connect(rpc_url: str, timeout: float = 15.0) -> Web3:
    """Client JSON-RPC pour Besu QBFT : l'extraData des blocs QBFT dépasse 32 octets (consensus)."""
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": timeout}))
    w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
    return w3


def to_hex(value) -> str:
    """bytes / HexBytes / str -> 0x + hexadécimal minuscule."""
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    text = str(value).lower()
    return text if text.startswith("0x") else "0x" + text


def code_hash(code) -> str:
    return to_hex(Web3.keccak(hexstr=to_hex(code)) if not isinstance(code, (bytes, bytearray)) else Web3.keccak(code))


def chain_identity(w3) -> ChainIdentity:
    return ChainIdentity(int(w3.eth.chain_id), to_hex(w3.eth.get_block(0)["hash"]))


def check_chain(manifest: dict, identity: ChainIdentity) -> list[str]:
    reasons = []
    expected = manifest["chain"]
    if identity.chain_id != expected["chain_id"]:
        reasons.append(f"chain_id {identity.chain_id} ≠ {expected['chain_id']} attendu par le manifeste")
    if identity.genesis_hash != expected["genesis_hash"].lower():
        reasons.append("bloc genesis différent : la chaîne a été réinitialisée ou ce n'est pas la même chaîne")
    return reasons


def check_deployed_code(manifest: dict, w3) -> list[str]:
    reasons = []
    for name, entry in manifest["contracts"].items():
        code = w3.eth.get_code(Web3.to_checksum_address(entry["address"]))
        if not code or len(bytes(code)) == 0:
            reasons.append(f"{name} : aucun code à {entry['address']}")
        elif code_hash(bytes(code)) != entry["runtime_code_hash"].lower():
            reasons.append(f"{name} : code présent à {entry['address']} différent du manifeste")
    return reasons


def require_compatible(manifest: dict, w3, *, expected_chain_id: int | None = None) -> ChainIdentity:
    """Lève IncompatibleChainError si chain_id, genesis ou code ne correspondent pas."""
    identity = chain_identity(w3)
    reasons = []
    if expected_chain_id is not None and identity.chain_id != expected_chain_id:
        reasons.append(f"chain_id {identity.chain_id} ≠ {expected_chain_id} configuré")
    reasons += check_chain(manifest, identity)
    if not reasons:  # inutile de lire le code d'une autre chaîne
        reasons += check_deployed_code(manifest, w3)
    if reasons:
        raise IncompatibleChainError(reasons)
    return identity


# ------------------------------------------------------------------ code compilé
def mask_immutables(code_hex: str, immutable_references: dict) -> str:
    """Remplace par des zéros les emplacements des valeurs immuables (fixées au constructeur)."""
    raw = bytearray(bytes.fromhex(code_hex.removeprefix("0x")))
    for refs in (immutable_references or {}).values():
        for ref in refs:
            start, length = int(ref["start"]), int(ref["length"])
            raw[start:start + length] = bytes(length)
    return raw.hex()


def matches_artifact(onchain_code, artifact: dict) -> bool:
    """Le code à l'adresse est-il celui de l'artefact compilé, valeurs immuables exceptées ?"""
    onchain = to_hex(onchain_code).removeprefix("0x")
    expected = artifact["deployedBytecode"].removeprefix("0x").lower()
    if len(onchain) != len(expected):
        return False
    refs = artifact.get("immutableReferences") or {}
    return mask_immutables(onchain, refs) == mask_immutables(expected, refs)
