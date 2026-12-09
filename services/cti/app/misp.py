"""Adaptateur PyMISP : diagnostic réseau/authentification avec erreurs assainies."""
from __future__ import annotations

import functools
import hashlib
import logging
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any

import requests
from pymisp import PyMISP
from pymisp.exceptions import MISPServerError, PyMISPError, PyMISPUnexpectedResponse

from app.events import EventPageRequest

# PyMISP journalise les en-têtes HTTP en DEBUG, dont Authorization. On interdit ce niveau
# pour éviter toute fuite de la clé API, même si le niveau racine de l'application est DEBUG.
logging.getLogger("pymisp").setLevel(logging.WARNING)


class MispUnavailable(RuntimeError):
    """Instance MISP arrêtée ou non joignable."""


class MispAuthenticationError(RuntimeError):
    """MISP a refusé la clé API."""


class MispInvalidResponse(RuntimeError):
    """MISP a répondu dans un format inattendu."""


@dataclass(frozen=True)
class MispDiagnostic:
    status: str
    version: str | None


def _exception_chain(exc: BaseException):
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _classify_error(exc: BaseException) -> RuntimeError:
    chain = list(_exception_chain(exc))
    if any(isinstance(item, (requests.exceptions.RequestException, socket.gaierror, TimeoutError, ConnectionError)) for item in chain):
        return MispUnavailable("Instance MISP indisponible.")
    if any(isinstance(item, MISPServerError) for item in chain):
        return MispUnavailable("Instance MISP indisponible.")
    message = " ".join(str(item) for item in chain)
    if re.search(r"\b(401|403)\b", message) or re.search(r"unauthori[sz]ed|forbidden|authentication failed", message, re.I):
        return MispAuthenticationError("Authentification MISP refusée.")
    if any(isinstance(item, (PyMISPUnexpectedResponse, PyMISPError)) for item in chain):
        return MispInvalidResponse("Réponse MISP invalide.")
    return MispInvalidResponse("Réponse MISP invalide.")


def _forget_on_error(method):
    """Après une erreur MISP, le client mis en cache est oublié (clé révoquée, MISP redémarré...)."""

    @functools.wraps(method)
    def wrapper(self, *, url: str, api_key: str, **kwargs):
        try:
            return method(self, url=url, api_key=api_key, **kwargs)
        except (MispUnavailable, MispAuthenticationError, MispInvalidResponse):
            self.forget(url, api_key)
            raise

    return wrapper


class PyMispAdapter:
    CLIENT_TTL_SECONDS = 300

    def __init__(self, *, timeout_seconds: float = 5, tls_verify: bool | str = True):
        self.timeout_seconds = timeout_seconds
        self.tls_verify = tls_verify
        # Un client PyMISP coûte plusieurs requêtes à l'ouverture (version, types, réglages) : on le réutilise
        # quelques minutes pour la même URL et la même clé. Clé du cache : empreinte, jamais la clé en clair.
        self._clients: dict[tuple[str, str], tuple[float, Any]] = {}
        self._clients_lock = threading.Lock()

    def _cache_key(self, url: str, api_key: str) -> tuple[str, str]:
        return url.rstrip("/"), hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def _client(self, url: str, api_key: str) -> Any:
        key = self._cache_key(url, api_key)
        now = time.monotonic()
        with self._clients_lock:
            cached = self._clients.get(key)
            if cached and now - cached[0] < self.CLIENT_TTL_SECONDS:
                return cached[1]
        try:
            client = PyMISP(
                url.rstrip("/") + "/",
                api_key,
                ssl=self.tls_verify,
                timeout=self.timeout_seconds,
                tool="ZeroTrustChain",
            )
        except Exception as exc:
            self.forget(url, api_key)
            raise _classify_error(exc) from None
        with self._clients_lock:
            self._clients[key] = (now, client)
        return client

    def forget(self, url: str, api_key: str) -> None:
        """Oublie le client après une erreur : la tentative suivante se reconnecte et revérifie la clé."""
        with self._clients_lock:
            self._clients.pop(self._cache_key(url, api_key), None)

    @_forget_on_error
    def diagnose(self, *, url: str, api_key: str) -> MispDiagnostic:
        self.forget(url, api_key)  # le diagnostic revérifie toujours la liaison et la clé
        client = self._client(url, api_key)
        raw_version = getattr(client, "_misp_version", None)
        version = ".".join(str(part) for part in raw_version) if isinstance(raw_version, (tuple, list)) else None
        return MispDiagnostic(status="connected", version=version)

    def _search(self, client: Any, **params: Any) -> list:
        try:
            result = client.search(controller="events", return_format="json", pythonify=False, **params)
        except Exception as exc:
            raise _classify_error(exc) from None
        # PyMISP renvoie un dict {"errors": ...} au lieu de lever une exception sur certaines erreurs HTTP.
        if isinstance(result, dict) and "errors" in result:
            raise _classify_error(PyMISPError(str(result["errors"])))
        if isinstance(result, dict) and isinstance(result.get("response"), list):
            result = result["response"]
        if not isinstance(result, list):
            raise MispInvalidResponse("Réponse MISP invalide.")
        return result

    @_forget_on_error
    def search_events(self, *, url: str, api_key: str, request: EventPageRequest) -> list:
        """Une page d'événements en métadonnées seules : jamais les attributs du corpus entier."""
        filters = request.filters
        params: dict[str, Any] = {"metadata": True, "page": request.page, "limit": request.limit}
        if filters.uuid:
            params["uuid"] = filters.uuid
        if filters.info:
            params["eventinfo"] = f"%{filters.info}%"
        if filters.date_from:
            params["date_from"] = filters.date_from.isoformat()
        if filters.date_to:
            params["date_to"] = filters.date_to.isoformat()
        if filters.ioc_type:
            params["type_attribute"] = filters.ioc_type
        return self._search(self._client(url, api_key), **params)

    @_forget_on_error
    def create_event(self, *, url: str, api_key: str, event: dict) -> dict:
        """Crée l'événement tel quel (UUID imposé) et vérifie que MISP a bien créé celui-là."""
        client = self._client(url, api_key)
        try:
            result = client.add_event(event, pythonify=False)
        except Exception as exc:
            raise _classify_error(exc) from None
        if isinstance(result, dict) and "errors" in result:
            raise _classify_error(PyMISPError(str(result["errors"])))
        created = result.get("Event") if isinstance(result, dict) else None
        if not isinstance(created, dict) or str(created.get("uuid", "")).lower() != event["uuid"]:
            raise MispInvalidResponse("Réponse MISP invalide.")
        return result

    @_forget_on_error
    def add_attributes(self, *, url: str, api_key: str, event_uuid: str, attributes: list[dict]) -> None:
        """Ajoute des attributs (UUID imposés) sans toucher à l'événement lui-même."""
        client = self._client(url, api_key)
        for attribute in attributes:
            try:
                result = client.add_attribute(event_uuid, attribute, pythonify=False)
            except Exception as exc:
                raise _classify_error(exc) from None
            if isinstance(result, dict) and "errors" in result:
                raise _classify_error(PyMISPError(str(result["errors"])))
            added = result.get("Attribute") if isinstance(result, dict) else None
            if not isinstance(added, dict) or str(added.get("uuid", "")).lower() != attribute["uuid"]:
                raise MispInvalidResponse("Réponse MISP invalide.")

    @_forget_on_error
    def get_event(self, *, url: str, api_key: str, event_uuid: str) -> dict | None:
        found = self._search(self._client(url, api_key), uuid=event_uuid, limit=1, page=1)
        for raw in found:
            event = raw.get("Event") if isinstance(raw, dict) else None
            # Le filtre uuid de MISP peut aussi viser des attributs : seul l'événement exact est renvoyé.
            if isinstance(event, dict) and str(event.get("uuid", "")).lower() == event_uuid.lower():
                return raw
        return None
