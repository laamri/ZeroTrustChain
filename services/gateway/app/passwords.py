"""Hachage des mots de passe : Argon2id (argon2-cffi, profil RFC 9106 « faible mémoire »).

Seul le hachage encodé (sel et paramètres inclus) est stocké. Aucun mot de passe n'est
journalisé ni renvoyé.
"""
from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.profiles import RFC_9106_LOW_MEMORY

PASSWORD_MIN = 12
PASSWORD_MAX = 256

_hasher = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)  # Argon2id, t=3, m=64 Mio, p=4

# Hachage d'un mot de passe aléatoire jamais divulgué : vérifié quand l'utilisateur
# n'existe pas, pour que la durée de réponse ne révèle pas l'existence d'un compte.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))


class PasswordPolicyError(ValueError):
    pass


def check_policy(password: str) -> None:
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise PasswordPolicyError(f"le mot de passe doit contenir entre {PASSWORD_MIN} et {PASSWORD_MAX} caractères")


def hash_password(password: str) -> str:
    check_policy(password)
    return _hasher.hash(password)


def verify_password(encoded: str | None, password: str) -> bool:
    """Vérifie en temps comparable que l'utilisateur existe ou non."""
    try:
        return _hasher.verify(encoded or _DUMMY_HASH, password) and encoded is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(encoded: str) -> bool:
    return _hasher.check_needs_rehash(encoded)


def is_argon2id(encoded: str) -> bool:
    return encoded.startswith("$argon2id$")
