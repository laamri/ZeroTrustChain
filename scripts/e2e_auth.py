"""Vérification de bout en bout de l'authentification sur la pile Docker Compose (US-008).

Parcours vérifié à travers le front Vite (5173) puis Nginx (8080) jusqu'à gateway-org-<x> :
connexion réussie, attributs du cookie, session, mauvais mot de passe, compte désactivé,
déconnexion puis réutilisation du jeton, session d'une organisation présentée à une autre.

Bibliothèque standard uniquement. Les mots de passe sont lus sur l'entrée masquée ou dans
les variables d'environnement ; ils ne sont jamais affichés ni écrits dans le rapport.

    python scripts/e2e_auth.py --org org-a --username analyste-a
    python scripts/e2e_auth.py --org org-a --username analyste-a --disabled-username desactive-a \
        --report Docs/evidence/US-008/e2e.json

Variables optionnelles : ZTC_E2E_PASSWORD, ZTC_E2E_DISABLED_PASSWORD.
"""
from __future__ import annotations

import argparse
import getpass
import http.client
import json
import os
import sys
from datetime import datetime, timezone
from http.cookies import SimpleCookie

COOKIE = "__Host-cti_session"


class Client:
    """Client HTTP minimal : connexion à 127.0.0.1, en-tête Host = <org>.localhost."""

    def __init__(self, port: int, org: str) -> None:
        self.port, self.host = port, f"{org}.localhost:{port}"
        self.cookie: str | None = None

    def request(self, method: str, path: str, body: dict | None = None, cookie: str | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {"Host": self.host, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        token = cookie if cookie is not None else self.cookie
        if token:
            headers["Cookie"] = f"{COOKIE}={token}"
        conn.request(method, path, body=data, headers=headers)
        res = conn.getresponse()
        raw = res.read()
        set_cookie = res.getheader("Set-Cookie")
        conn.close()
        return res.status, dict(res.getheaders()), raw.decode("utf-8", "replace"), set_cookie


def cookie_attributes(set_cookie: str) -> dict:
    parsed = SimpleCookie()
    parsed.load(set_cookie)
    morsel = parsed[COOKIE]
    lowered = set_cookie.lower()
    return {
        "name": COOKIE,
        "httponly": "httponly" in lowered,
        "secure": "secure" in lowered,
        "samesite": morsel["samesite"],
        "path": morsel["path"],
        "domain_absent": not morsel["domain"],
        "max_age": morsel["max-age"],
    }


def main() -> int:
    sys.stdout.reconfigure(errors="replace")  # consoles Windows non UTF-8
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--org", default="org-a")
    p.add_argument("--other-org", default="org-b")
    p.add_argument("--username", required=True)
    p.add_argument("--disabled-username")
    p.add_argument("--port", type=int, default=5173, help="5173 (front Vite) ou 8080 (Nginx)")
    p.add_argument("--report", help="écrit un rapport JSON sans secret")
    args = p.parse_args()

    password = os.environ.get("ZTC_E2E_PASSWORD") or getpass.getpass(f"Mot de passe de {args.username} : ")
    disabled_password = None
    if args.disabled_username:
        disabled_password = os.environ.get("ZTC_E2E_DISABLED_PASSWORD") or getpass.getpass(
            f"Mot de passe de {args.disabled_username} : ")

    results: list[dict] = []

    def check(name: str, ok: bool, **observed) -> None:
        results.append({"check": name, "ok": bool(ok), **observed})
        print(f"[{'OK' if ok else 'ÉCHEC'}] {name} {json.dumps(observed, ensure_ascii=False)}")

    secrets_seen = [password] + ([disabled_password] if disabled_password else [])

    def leaks(*texts: str) -> bool:
        return any(s and s in t for s in secrets_seen for t in texts)

    c = Client(args.port, args.org)

    status, _, body, _ = c.request("GET", "/api/v1/auth/session")
    check("session absente refusée", status == 401 and json.loads(body)["code"] == "UNAUTHENTICATED", status=status)

    status, headers, body, set_cookie = c.request("POST", "/api/v1/auth/login",
                                                  {"username": args.username, "password": password + "x"})
    check("mot de passe erroné refusé", status == 401 and not set_cookie and not leaks(body, str(headers)),
          status=status, code=json.loads(body).get("code"))

    status, headers, body, set_cookie = c.request("POST", "/api/v1/auth/login",
                                                  {"username": args.username, "password": password})
    attrs = cookie_attributes(set_cookie) if set_cookie else {}
    check("connexion réussie", status == 204 and bool(set_cookie), status=status)
    check("cookie __Host- HttpOnly Secure SameSite=Strict Path=/ sans Domain",
          attrs.get("httponly") and attrs.get("secure") and str(attrs.get("samesite")).lower() == "strict"
          and attrs.get("path") == "/" and attrs.get("domain_absent"), cookie=attrs)
    parsed = SimpleCookie()
    parsed.load(set_cookie or "")
    token = parsed[COOKIE].value if COOKIE in parsed else None
    c.cookie = token

    status, _, body, _ = c.request("GET", "/api/v1/auth/session")
    session = json.loads(body) if status == 200 else {}
    check("espace : session et organisation courante", status == 200 and bool(session.get("org_id")),
          status=status, org_name=session.get("org_name"), role=session.get("role"),
          username=session.get("username"))

    other = Client(args.port, args.other_org)
    status, _, body, _ = other.request("GET", "/api/v1/auth/session", cookie=token)
    check(f"session de {args.org} refusée par {args.other_org}", status == 401, status=status)

    if args.disabled_username:
        status, _, body, set_cookie = c.request("POST", "/api/v1/auth/login",
                                                {"username": args.disabled_username, "password": disabled_password},
                                                cookie="")
        check("compte désactivé refusé", status == 401 and not set_cookie and not leaks(body), status=status)

    status, _, _, set_cookie = c.request("POST", "/api/v1/auth/logout")
    check("déconnexion", status == 204 and "max-age=0" in (set_cookie or "").lower(), status=status)
    status, _, body, _ = c.request("GET", "/api/v1/auth/session", cookie=token)
    check("jeton réutilisé après déconnexion refusé", status == 401, status=status)
    status, _, body, _ = c.request("POST", "/api/v1/auth/logout", cookie=token)
    check("seconde déconnexion avec l'ancien jeton refusée", status == 401, status=status)

    ok = all(r["ok"] for r in results)
    if args.report:
        report = {
            "story": "US-008",
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "entry": f"http://{args.org}.localhost:{args.port}",
            "note": "Aucun mot de passe, jeton ni valeur de cookie n'est enregistré.",
            "passed": sum(r["ok"] for r in results),
            "total": len(results),
            "results": results,
        }
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
            f.write("\n")
    print(f"{sum(r['ok'] for r in results)}/{len(results)} contrôles réussis")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
