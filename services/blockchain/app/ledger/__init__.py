"""Adaptateur de registre (US-013) : signature locale, nonces, suivi des reçus."""
from __future__ import annotations

from app.config import ConfigError, Settings
from app.ledger.keys import KeyFileError, LocalSigner, load_optional
from app.ledger.store import TxStore


def build_ledger(settings: Settings):
    """Construit l'adaptateur si RPC et manifeste sont configurés ; sinon None (routes en 503).

    Un chemin de clé configuré mais absent, illisible ou trop ouvert empêche le démarrage :
    mieux vaut un conteneur arrêté qu'un service qui accepte des commandes qu'il ne peut signer.
    """
    if not settings.ledger_configured:
        return None
    from ztc_chain import compat  # web3 n'est importé que si l'adaptateur est configuré

    from app.ledger.adapter import Ledger

    try:
        publisher = load_optional(settings.tx_key_file, "transaction")
        governance = load_optional(settings.governance_key_file, "gouvernance")
    except KeyFileError as exc:
        raise ConfigError(str(exc)) from None
    w3 = compat.connect(settings.chain_rpc_url, timeout=10.0)
    return Ledger(w3=w3, manifest_file=settings.chain_manifest_file, expected_chain_id=settings.chain_id,
                  store=TxStore(settings.data_dir / "ledger.sqlite3"), publisher=publisher, governance=governance)


__all__ = ["KeyFileError", "LocalSigner", "build_ledger"]
