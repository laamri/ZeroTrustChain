"""Limitation des essais de connexion (fenêtre glissante, persistée en SQLite).

Deux compteurs d'échecs indépendants :
- par identifiant : protège un compte contre la force brute ;
- par client : limite le balayage de nombreux identifiants depuis une même source.

Au-delà du seuil, la connexion est refusée en 429, **même avec le bon mot de passe**,
jusqu'à la sortie de la fenêtre. Une connexion réussie remet à zéro le compteur de
l'identifiant concerné.
"""
from __future__ import annotations

import time

from ztc_auth import ProblemError

from app.config import Settings
from app.store import Store, normalize_username


class LoginRateLimiter:
    def __init__(self, settings: Settings, store: Store) -> None:
        self.window = settings.login_window_seconds
        self.limits = {"user": settings.login_max_failures_per_user, "client": settings.login_max_failures_per_client}
        self.store = store

    def _keys(self, username: str, client: str) -> dict[str, str]:
        return {"user": normalize_username(username), "client": client}

    def check(self, username: str, client: str) -> None:
        now = int(time.time())
        since = now - self.window
        retry_after = 0
        for scope, key in self._keys(username, client).items():
            count, first = self.store.failures_since(scope, key, since)
            if count >= self.limits[scope]:
                retry_after = max(retry_after, (first or now) + self.window - now)
        if retry_after:
            raise ProblemError(
                "RATE_LIMITED",
                "Trop de tentatives de connexion. Réessayez plus tard.",
                headers={"Retry-After": str(max(1, retry_after))},
            )

    def record_failure(self, username: str, client: str) -> None:
        now = int(time.time())
        for scope, key in self._keys(username, client).items():
            self.store.record_failure(scope, key, now)
        self.store.purge_failures(now - self.window)

    def record_success(self, username: str) -> None:
        self.store.clear_failures("user", normalize_username(username))

    # Activation d'un compte (US-016) : pas d'identifiant connu, seul le client est compté.
    def check_activation(self, client: str) -> None:
        now = int(time.time())
        count, first = self.store.failures_since("client", f"activation:{client}", now - self.window)
        if count >= self.limits["user"]:
            raise ProblemError(
                "RATE_LIMITED",
                "Trop de tentatives d'activation. Réessayez plus tard.",
                headers={"Retry-After": str(max(1, (first or now) + self.window - now))},
            )

    def record_activation_failure(self, client: str) -> None:
        now = int(time.time())
        self.store.record_failure("client", f"activation:{client}", now)
        self.store.purge_failures(now - self.window)
