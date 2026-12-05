"""Bibliothèque partagée ZeroTrustChain pour la chaîne : manifeste de déploiement et compatibilité
(US-012), utilisée par tools/chain/deploy_core.py et par le service blockchain (US-013)."""
from ztc_chain.compat import ChainIdentity, IncompatibleChainError, chain_identity, require_compatible
from ztc_chain.manifest import FORMAT, ManifestError

__all__ = ["FORMAT", "ChainIdentity", "IncompatibleChainError", "ManifestError", "chain_identity",
           "require_compatible"]
