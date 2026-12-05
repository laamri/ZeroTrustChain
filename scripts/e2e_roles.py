"""Vérification de bout en bout des rôles et de l'isolation sur la pile Docker Compose (US-009).

Chaque utilisateur se connecte à la passerelle de son organisation ; les requêtes vers
/api/v1/sharing, /api/v1/cti et /api/v1/auth/users sont relayées et contrôlées par le
middleware partagé dans chaque service. Les routes métier ne sont pas encore livrées : une
action **autorisée** répond 404 (NOT_FOUND) après le contrôle d'accès, une action
**interdite** répond 403 (ROLE_FORBIDDEN).

    python scripts/e2e_roles.py --reader lecteur-a --contributor analyste-a --admin admin-a

Mots de passe : saisie masquée, ou variables ZTC_E2E_PASSWORD_<IDENTIFIANT> (tirets en
soulignés, majuscules). Rien n'est affiché ni écrit dans le rapport.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from http.cookies import SimpleCookie

sys.path.insert(0, os.path.dirname(__file__))
from e2e_auth import COOKIE, Client  # noqa: E402

ORG_B = "0x8d62e18d2c6e0015f07656ec271321ec6f2d1d1abe6bc45709e5543df33d69a4"


def password_for(username: str) -> str:
    var = "ZTC_E2E_PASSWORD_" + username.upper().replace("-", "_")
    return os.environ.get(var) or getpass.getpass(f"Mot de passe de {username} : ")


def login(c: Client, username: str, password: str) -> str:
    status, _, _, set_cookie = c.request("POST", "/api/v1/auth/login", {"username": username, "password": password},
                                         cookie="")
    if status != 204:
        raise SystemExit(f"connexion de {username} impossible ({status})")
    parsed = SimpleCookie()
    parsed.load(set_cookie)
    return parsed[COOKIE].value


def main() -> int:
    sys.stdout.reconfigure(errors="replace")  # consoles Windows non UTF-8
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--org", default="org-a")
    p.add_argument("--other-org", default="org-b")
    p.add_argument("--reader", required=True)
    p.add_argument("--contributor", required=True)
    p.add_argument("--admin", required=True)
    p.add_argument("--port", type=int, default=5173)
    p.add_argument("--report")
    args = p.parse_args()

    c = Client(args.port, args.org)
    tokens = {role: login(c, user, password_for(user))
              for role, user in (("reader", args.reader), ("contributor", args.contributor), ("org_admin", args.admin))}
    results = []

    def check(name, expected_status, expected_code, role, method, path, body=None, client=None, extra=None):
        cl = client or c
        token = tokens.get(role, "") if role else ""
        status, _, raw, _ = cl.request(method, path, body if body is not None else {}, cookie=token)
        code = json.loads(raw).get("code") if raw.startswith("{") else None
        ok = status == expected_status and code == expected_code
        results.append({"check": name, "ok": ok, "role": role, "request": f"{method} {path.split('?')[0]}",
                        "status": status, "code": code, "expected": f"{expected_status} {expected_code}"})
        print(f"[{'OK' if ok else 'ÉCHEC'}] {name} -> {status} {code}")

    draft = str(uuid.uuid4())
    publish = f"/api/v1/sharing/drafts/{draft}/publish"
    # Critère 3 : sans session et route inconnue
    check("sans session : route protégée refusée", 401, "UNAUTHENTICATED", None, "GET", "/api/v1/sharing/catalog")
    check("route hors contrat refusée", 404, "NOT_FOUND", "org_admin", "GET", "/api/v1/sharing/administration")
    # Critère 1 : lecteur
    check("lecteur : consultation autorisée (route non livrée)", 404, "NOT_FOUND", "reader", "GET", "/api/v1/sharing/catalog")
    check("lecteur : publication refusée par le service sharing", 403, "ROLE_FORBIDDEN", "reader", "POST", publish)
    check("lecteur : création d'événement refusée par le service cti", 403, "ROLE_FORBIDDEN", "reader", "POST", "/api/v1/cti/events")
    check("analyste : publication autorisée (route non livrée)", 404, "NOT_FOUND", "contributor", "POST", publish)
    # Identifiants envoyés par le client : sans effet
    check("lecteur : org_id/rôle injectés dans la requête ignorés", 403, "ROLE_FORBIDDEN", "reader", "POST",
          f"{publish}?org_id={ORG_B}&role=org_admin", {"org_id": ORG_B, "role": "org_admin"})
    # Critère 2 : gestion des utilisateurs
    check("analyste : gestion des utilisateurs refusée", 403, "ROLE_FORBIDDEN", "contributor", "POST", "/api/v1/auth/users",
          {"username": "x", "role": "reader"})
    check("admin-org : gestion de ses utilisateurs autorisée (route hors périmètre)", 404, "NOT_FOUND", "org_admin",
          "POST", "/api/v1/auth/users", {"username": "x", "role": "reader"})
    other = Client(args.port, args.other_org)
    check(f"admin-org de {args.org} : utilisateurs de {args.other_org} refusés", 401, "UNAUTHENTICATED", "org_admin",
          "PATCH", f"/api/v1/auth/users/{uuid.uuid4()}", {"role": "org_admin"}, client=other)
    check(f"admin-org de {args.org} : services de {args.other_org} refusés", 401, "UNAUTHENTICATED", "org_admin",
          "GET", "/api/v1/sharing/catalog", client=other)

    for token in tokens.values():
        c.request("POST", "/api/v1/auth/logout", cookie=token)

    ok = all(r["ok"] for r in results)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump({"story": "US-009",
                       "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                       "entry": f"http://{args.org}.localhost:{args.port}",
                       "note": "Aucun mot de passe, jeton ni valeur de cookie n'est enregistré.",
                       "passed": sum(r["ok"] for r in results), "total": len(results), "results": results},
                      f, ensure_ascii=False, indent=2)
            f.write("\n")
    print(f"{sum(r['ok'] for r in results)}/{len(results)} contrôles réussis")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
