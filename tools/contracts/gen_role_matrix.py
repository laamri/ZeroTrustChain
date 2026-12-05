"""Génère la matrice des rôles versionnée à partir des `x-roles` des contrats OpenAPI (US-009).

    python tools/contracts/gen_role_matrix.py          # écrit role-matrix.v1.json et role-matrix.md
    python tools/contracts/gen_role_matrix.py --check  # code ≠ 0 si les fichiers versionnés divergent

Source unique : `Docs/contracts/v1/openapi/*.openapi.yaml`. La matrice JSON est lue telle
quelle par la bibliothèque partagée `libs/ztc_auth` (services) et par le front : aucune
copie manuelle ne peut diverger, `make contracts-check` refuse tout écart.
"""
from __future__ import annotations

import json
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
V1 = ROOT / "Docs/contracts/v1"
JSON_OUT = V1 / "role-matrix.v1.json"
MD_OUT = V1 / "role-matrix.md"
METHODS = ("get", "post", "put", "patch", "delete")
MATRIX_VERSION = "1.0.0"
LABELS = {
    "coordinator": "coordinateur",
    "org_admin": "admin-org",
    "contributor": "analyste (contributor)",
    "reader": "lecteur",
}


def human_roles() -> list[str]:
    common = json.loads((V1 / "schemas/common.schema.json").read_text(encoding="utf-8"))
    return list(common["$defs"]["Role"]["enum"])


def is_known_principal(value: str, roles: list[str]) -> bool:
    return value in roles or value == "anonymous" or value.startswith(("service:", "org:"))


def build() -> dict:
    roles = human_roles()
    operations = []
    for spec_path in sorted((V1 / "openapi").glob("*.openapi.yaml")):
        spec = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
        service = spec["info"]["x-owner-service"]
        for path, item in spec["paths"].items():
            for method in METHODS:
                if method not in item:
                    continue
                op = item[method]
                allowed = list(op["x-roles"])
                unknown = [r for r in allowed if not is_known_principal(r, roles)]
                if unknown:
                    raise ValueError(f"{method.upper()} {path} : rôle inconnu {unknown}")
                operations.append({
                    "operation_id": op["operationId"],
                    "service": service,
                    "method": method.upper(),
                    "path": path,
                    "roles": allowed,
                })
    operations.sort(key=lambda o: (o["service"], o["path"], o["method"]))
    return {
        "$comment": "Généré par tools/contracts/gen_role_matrix.py depuis les x-roles OpenAPI. Ne pas éditer.",
        "version": MATRIX_VERSION,
        "roles": roles,
        "default": "deny",
        "principals": {
            "anonymous": "sans session",
            "service:<nom>": "appel interne d'un service de la même organisation",
            "org:<qualité>": "organisation distante vérifiée par signature et registre",
        },
        "operations": operations,
    }


def render_markdown(matrix: dict) -> str:
    roles = matrix["roles"]
    lines = [
        "# Matrice des rôles — CTI-SHARE v1",
        "",
        f"Version **{matrix['version']}**, générée par `python tools/contracts/gen_role_matrix.py` depuis les `x-roles` des "
        "contrats OpenAPI. Ne pas éditer : modifier le contrat puis régénérer. Le fichier lu par le code est "
        "[role-matrix.v1.json](role-matrix.v1.json).",
        "",
        "Règles : refus par défaut (route absente, absence de session, rôle inconnu) ; organisation et rôle viennent "
        "uniquement de la session validée ou du jeton de service, jamais d'un identifiant envoyé par le client. "
        "Le rôle « analyste » des tickets correspond à `contributor`.",
        "",
        "| Service | Méthode | Route | " + " | ".join(LABELS.get(r, r) for r in roles) + " | Autres principaux |",
        "|---|---|---|" + "---|" * len(roles) + "---|",
    ]
    for op in matrix["operations"]:
        cells = ["✅" if r in op["roles"] else "—" for r in roles]
        others = ", ".join(r for r in op["roles"] if r not in roles) or ""
        lines.append(f"| {op['service']} | {op['method']} | `{op['path']}` | " + " | ".join(cells) + f" | {others} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    matrix = build()
    json_text = json.dumps(matrix, ensure_ascii=False, indent=2) + "\n"
    md_text = render_markdown(matrix)
    if "--check" in sys.argv:
        stale = [p.name for p, t in ((JSON_OUT, json_text), (MD_OUT, md_text))
                 if not p.exists() or p.read_text(encoding="utf-8").replace("\r\n", "\n") != t]
        if stale:
            print(f"matrice des rôles obsolète : {stale} — lancer python tools/contracts/gen_role_matrix.py")
            return 1
        print(f"matrice des rôles à jour ({len(matrix['operations'])} opérations)")
        return 0
    JSON_OUT.write_text(json_text, encoding="utf-8", newline="\n")
    MD_OUT.write_text(md_text, encoding="utf-8", newline="\n")
    print(f"{JSON_OUT.relative_to(ROOT)} et {MD_OUT.relative_to(ROOT)} écrits ({len(matrix['operations'])} opérations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
