"""Signature locale des transactions (US-013).

La clé de transaction (secp256k1, US-005) est lue dans un fichier monté en lecture seule. Elle
ne quitte jamais ce module : pas de journalisation, pas de représentation textuelle, pas de
message d'erreur qui la contienne. Seule l'adresse publique est exposée.
"""
from __future__ import annotations

import os
import re
import stat
import threading
from pathlib import Path

from eth_account import Account

KEY_PATTERN = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")


class KeyFileError(RuntimeError):
    """Fichier de clé absent, illisible, invalide ou trop ouvert. Le message ne contient jamais la clé."""


class LocalSigner:
    """Compte qui signe localement ; un verrou par compte sérialise ses soumissions (nonces)."""

    __slots__ = ("_account", "address", "label", "lock")

    def __init__(self, path: Path, label: str) -> None:
        try:
            info = path.stat()
            text = path.read_text(encoding="utf-8").strip()
        except OSError:
            raise KeyFileError(f"clé {label} absente ou illisible") from None
        if os.name == "posix" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise KeyFileError(f"clé {label} : permissions trop larges (0600 attendu)")
        if not KEY_PATTERN.fullmatch(text):
            raise KeyFileError(f"clé {label} invalide (64 hexadécimaux attendus)")
        self._account = Account.from_key(text)
        del text
        self.address: str = self._account.address
        self.label = label
        self.lock = threading.Lock()

    def sign(self, tx: dict):
        return self._account.sign_transaction(tx)

    def __repr__(self) -> str:  # jamais la clé, même dans une trace
        return f"LocalSigner({self.label}, {self.address})"

    __str__ = __repr__

    def __reduce__(self):  # empêche toute sérialisation (pickle) du compte
        raise TypeError("LocalSigner ne peut pas être sérialisé")


def load_optional(path: Path | None, label: str) -> LocalSigner | None:
    return LocalSigner(path, label) if path is not None else None
