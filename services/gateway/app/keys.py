"""Clés propres à l'instance de passerelle d'une organisation.

Générées au premier démarrage (CSPRNG) dans le volume de données de l'instance, en mode
0600, jamais versionnées, jamais journalisées, jamais envoyées au navigateur. Chaque
organisation a donc ses propres clés : un jeton émis par A est refusé par B.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

SESSION_KEY_BYTES = 32


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.parent.chmod(0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def load_or_create_session_key(data_dir: Path) -> bytes:
    path = data_dir / "keys" / "session-hmac.key"
    try:
        _write_new(path, secrets.token_bytes(SESSION_KEY_BYTES))
    except FileExistsError:
        pass
    key = path.read_bytes()
    if len(key) != SESSION_KEY_BYTES:
        raise RuntimeError("clé de session corrompue : longueur inattendue")
    return key
