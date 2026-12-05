"""Adaptateur PyMISP : diagnostic réseau/authentification avec erreurs assainies."""
from __future__ import annotations

import logging
import re
import socket
from dataclasses import dataclass
from typing import Any

import requests
from pymisp import PyMISP
from pymisp.exceptions import MISPServerError, PyMISPError, PyMISPUnexpectedResponse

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


class PyMispAdapter:
    def __init__(self, *, timeout_seconds: float = 5, tls_verify: bool | str = True):
        self.timeout_seconds = timeout_seconds
        self.tls_verify = tls_verify

    def diagnose(self, *, url: str, api_key: str) -> MispDiagnostic:
        try:
            client: Any = PyMISP(
                url.rstrip("/") + "/",
                api_key,
                ssl=self.tls_verify,
                timeout=self.timeout_seconds,
                tool="ZeroTrustChain",
            )
        except Exception as exc:
            raise _classify_error(exc) from None
        raw_version = getattr(client, "_misp_version", None)
        version = ".".join(str(part) for part in raw_version) if isinstance(raw_version, (tuple, list)) else None
        return MispDiagnostic(status="connected", version=version)
