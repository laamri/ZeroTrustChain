"""Matrice des rôles versionnée (Docs/contracts/v1/role-matrix.v1.json).

Générée depuis les `x-roles` OpenAPI par tools/contracts/gen_role_matrix.py ; lue telle
quelle ici et par le front. Aucune copie de la matrice n'existe dans le code.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

ENV_VAR = "ZTC_ROLE_MATRIX_FILE"
# Dépôt : libs/ztc_auth/ztc_auth/matrix.py -> racine = parents[3]
REPO_DEFAULT = Path(__file__).resolve().parents[3] / "Docs" / "contracts" / "v1" / "role-matrix.v1.json"
PARAM = re.compile(r"\{[^/{}]+\}")


@dataclass(frozen=True)
class Operation:
    operation_id: str
    service: str
    method: str
    path: str
    roles: frozenset[str]
    pattern: re.Pattern = field(compare=False, repr=False)

    def allows(self, role: str) -> bool:
        return role in self.roles or (isinstance(role, str) and role.startswith("service:") and "service:*" in self.roles)

    @property
    def human_roles(self) -> frozenset[str]:
        return frozenset(r for r in self.roles if ":" not in r and r != "anonymous")

    @property
    def anonymous(self) -> bool:
        return "anonymous" in self.roles


def _compile(path: str) -> re.Pattern:
    parts = PARAM.split(path)
    regex = "[^/]+".join(re.escape(p) for p in parts)
    return re.compile(f"^{regex}$")


class RoleMatrix:
    def __init__(self, data: dict) -> None:
        if data.get("default") != "deny":
            raise ValueError("la matrice doit refuser par défaut")
        self.version: str = data["version"]
        self.roles: tuple[str, ...] = tuple(data["roles"])
        self.operations: tuple[Operation, ...] = tuple(
            Operation(o["operation_id"], o["service"], o["method"].upper(), o["path"], frozenset(o["roles"]),
                      _compile(o["path"]))
            for o in data["operations"]
        )
        self._by_id = {o.operation_id: o for o in self.operations}

    @classmethod
    def load(cls, path: str | Path | None = None) -> "RoleMatrix":
        source = Path(path or os.environ.get(ENV_VAR) or REPO_DEFAULT)
        return cls(json.loads(source.read_text(encoding="utf-8")))

    def with_operations(self, extra: list[dict]) -> "RoleMatrix":
        """Matrice étendue d'opérations de démonstration (tests uniquement)."""
        data = {
            "version": self.version, "roles": list(self.roles), "default": "deny",
            "operations": [
                {"operation_id": o.operation_id, "service": o.service, "method": o.method, "path": o.path,
                 "roles": sorted(o.roles)} for o in self.operations
            ] + extra,
        }
        return RoleMatrix(data)

    def operation(self, operation_id: str) -> Operation:
        return self._by_id[operation_id]

    def match(self, method: str, path: str, services: set[str] | frozenset[str]) -> Operation | None:
        """Opération du contrat correspondant exactement à (méthode, chemin) pour ces services."""
        method = method.upper()
        for op in self.operations:
            if op.service in services and op.method == method and op.pattern.match(path):
                return op
        return None

    def is_known_role(self, role: object) -> bool:
        return isinstance(role, str) and role in self.roles

    def allowed_operations(self, role: str) -> list[str]:
        return [o.operation_id for o in self.operations if o.allows(role)]
