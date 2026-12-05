"""Configuration MISP persistée par instance CTI, sans stocker la clé API."""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

SECRET_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class MispConfigError(ValueError):
    """Configuration MISP absente, invalide ou secret inaccessible."""


class MispConfigScopeError(RuntimeError):
    """Le fichier de configuration n'appartient pas à cette instance CTI."""


@dataclass(frozen=True)
class MispConnectionConfig:
    url: str
    secret_ref: str


class MispConfigStore:
    def __init__(self, *, org_slug: str, org_id: str, data_dir: Path, secrets_dir: Path):
        self.org_slug = org_slug
        self.org_id = org_id
        self.path = data_dir / "misp-connection.json"
        self.secrets_dir = secrets_dir

    @staticmethod
    def _validate_url(url: str) -> str:
        value = url.strip().rstrip("/")
        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError as exc:
            raise MispConfigError("L'URL MISP est mal formée.") from exc
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or (port is not None and not 1 <= port <= 65535)
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise MispConfigError("L'URL MISP doit être une URL HTTPS valide, sans identifiants ni paramètres.")
        if any(char.isspace() for char in value):
            raise MispConfigError("L'URL MISP contient un caractère interdit.")
        return value

    @staticmethod
    def _validate_secret_ref(secret_ref: str) -> str:
        value = secret_ref.strip()
        if not SECRET_REF.fullmatch(value) or value in {".", ".."}:
            raise MispConfigError("La référence du secret MISP est invalide.")
        return value

    def load(self) -> MispConnectionConfig | None:
        if not self.path.exists():
            url = os.environ.get("MISP_URL", "").strip()
            if not url:
                return None
            return MispConnectionConfig(
                url=self._validate_url(url),
                secret_ref=self._validate_secret_ref(os.environ.get("MISP_API_KEY_SECRET_REF", "misp_api_key")),
            )
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise MispConfigError("Le fichier de configuration MISP est illisible.") from exc
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            raise MispConfigError("Le fichier de configuration MISP a un format non pris en charge.")
        if data.get("org_slug") != self.org_slug or data.get("org_id") != self.org_id:
            raise MispConfigScopeError("La configuration MISP ne correspond pas à cette organisation.")
        try:
            return MispConnectionConfig(
                url=self._validate_url(data["url"]),
                secret_ref=self._validate_secret_ref(data["secret_ref"]),
            )
        except (KeyError, TypeError) as exc:
            raise MispConfigError("Le fichier de configuration MISP est incomplet.") from exc

    def save(self, url: str, secret_ref: str) -> MispConnectionConfig:
        config = MispConnectionConfig(
            url=self._validate_url(url),
            secret_ref=self._validate_secret_ref(secret_ref),
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "org_slug": self.org_slug,
            "org_id": self.org_id,
            "url": config.url,
            "secret_ref": config.secret_ref,
        }
        fd, temp_name = tempfile.mkstemp(prefix=".misp-connection-", dir=self.path.parent)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, self.path)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            Path(temp_name).unlink(missing_ok=True)
            raise
        return config

    def read_api_key(self, secret_ref: str) -> str:
        reference = self._validate_secret_ref(secret_ref)
        base = self.secrets_dir.resolve()
        candidate = (base / reference).resolve()
        if candidate.parent != base or not candidate.is_file():
            raise MispConfigError("Le secret référencé est indisponible.")
        try:
            key = candidate.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as exc:
            raise MispConfigError("Le secret référencé est illisible.") from exc
        if not key or len(key) > 4096 or any(char.isspace() for char in key):
            raise MispConfigError("Le secret référencé est vide ou invalide.")
        return key
