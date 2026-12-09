"""Vérification de bout en bout des demandes d'adhésion sur la pile Docker Compose (US-014).

Parcours vérifié à travers le front Vite (5173) puis Nginx (8080), gateway-org-d et le service
admin en HTTPS : dépôt anonyme, suivi par jeton, refus d'un autre jeton, doublon, champ invalide,
consultation réservée au coordinateur, routes absentes chez les participants.

Bibliothèque standard uniquement. Les clés publiques sont celles de l'exemple v1 (organisation A
de test). Le mot de passe du coordinateur est lu sur l'entrée masquée ou dans ZTC_E2E_PASSWORD ;
ni lui, ni le jeton de suivi, ni le cookie ne sont affichés ou écrits dans le rapport.

Chaque exécution dépose 3 demandes : la limite est de 5 dépôts par heure pour l'adresse de la
passerelle du coordinateur.

    python scripts/e2e_membership.py --coordinator coordinateur --report Docs/evidence/US-014/e2e.json
"""
from __future__ import annotations

import argparse
import getpass
import http.client
import json
import os
import secrets
import sys
import uuid
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "/api/v1/admin/membership-requests"
COOKIE = "__Host-cti_session"


class Client:
    def __init__(self, port: int, org: str) -> None:
        self.port, self.host, self.cookie = port, f"{org}.localhost:{port}", None

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        all_headers = {"Host": self.host, "Accept": "application/json", **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            all_headers["Content-Type"] = "application/json"
        if self.cookie:
            all_headers["Cookie"] = f"{COOKIE}={self.cookie}"
        conn.request(method, path, body=data, headers=all_headers)
        res = conn.getresponse()
        raw = res.read().decode("utf-8", "replace")
        set_cookie = res.getheader("Set-Cookie")
        conn.close()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return res.status, {k.lower(): v for k, v in res.getheaders()}, payload, raw, set_cookie


def application(run: str) -> dict:
    org = json.loads((ROOT / "Docs/contracts/v1/examples/valid/organization.json").read_text(encoding="utf-8"))
    enc, sig = org["encryption_keys"][0], org["request_signing_keys"][0]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "legal_name": f"Entreprise E2E {run} SAS",
        "contact_email": f"securite-{run}@e2e.test",
        "display_name": f"E2E {run}",
        "exchange_endpoint": f"https://exchange-{run}.e2e.test",
        "encryption_key": {"kid": f"e2e-{run}-enc", "alg": enc["alg"], "public_key_pem": enc["public_key_pem"],
                           "fingerprint_sha256": enc["fingerprint_sha256"], "not_before": now},
        "request_signing_key": {"kid": f"e2e-{run}-sig", "alg": sig["alg"], "public_key": sig["public_key"],
                                "not_before": now},
        "publisher_account": "0x" + secrets.token_hex(20),
    }


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--coordinator", required=True, help="compte coordinator de gateway-org-d")
    p.add_argument("--participant-org", default="org-a")
    p.add_argument("--port", type=int, default=5173, help="5173 (front Vite) ou 8080 (Nginx)")
    p.add_argument("--report")
    args = p.parse_args()
    password = os.environ.get("ZTC_E2E_PASSWORD") or getpass.getpass(f"Mot de passe de {args.coordinator} : ")

    d, participant = Client(args.port, "org-d"), Client(args.port, args.participant_org)
    run = secrets.token_hex(4)
    body = application(run)
    results, secrets_seen = [], set()

    def check(name, ok, status, code=None, detail=None):
        results.append({"check": name, "ok": bool(ok), "status": status, "code": code, **({"detail": detail} if detail else {})})
        print(f"[{'OK ' if ok else 'ÉCHEC'}] {name} -> {status}{f' {code}' if code else ''}")

    def code_of(payload):
        return payload.get("code") if isinstance(payload, dict) else None

    # 1. Dépôt anonyme valide
    status, headers, created, _, _ = d.request("POST", BASE, body)
    token = (created or {}).get("tracking_token", "")
    request_id = (created or {}).get("request_id", "")
    secrets_seen.add(token)
    check("dépôt anonyme : identifiant, statut pending, jeton de 43 caractères",
          status == 201 and created.get("status") == "pending" and len(token) == 43
          and headers.get("location") == f"{BASE}/{request_id}/status", status)

    # 2. Suivi par le demandeur
    status, _, followed, raw, _ = d.request("GET", f"{BASE}/{request_id}/status",
                                            headers={"Authorization": f"Bearer {token}"})
    check("suivi avec son jeton : statut et dates seulement",
          status == 200 and set(followed or {}) == {"request_id", "status", "submitted_at", "updated_at"}
          and body["contact_email"] not in raw and body["legal_name"] not in raw, status)

    # 3. Refus du suivi
    forged = token[:-1] + ("A" if token[-1] != "A" else "B")
    s1, _, p1, _, _ = d.request("GET", f"{BASE}/{request_id}/status", headers={"Authorization": f"Bearer {forged}"})
    s2, _, p2, _, _ = d.request("GET", f"{BASE}/{uuid.uuid4()}/status", headers={"Authorization": f"Bearer {token}"})
    s3, _, p3, _, _ = d.request("GET", f"{BASE}/{request_id}/status")
    check("jeton modifié, jeton présenté pour une autre demande, absence de jeton : même refus",
          (s1, s2, s3) == (401, 401, 401) and p1.get("detail") == p2.get("detail") == p3.get("detail"),
          [s1, s2, s3], code_of(p1))

    # 4. Doublon actif
    duplicate = {**application(secrets.token_hex(4)), "publisher_account": body["publisher_account"].upper().replace("0X", "0x")}
    status, _, problem, _, _ = d.request("POST", BASE, duplicate)
    check("doublon actif (même compte de publication) refusé avec le champ en cause",
          status == 409 and code_of(problem) == "CONFLICT"
          and [e["pointer"] for e in problem.get("errors", [])] == ["/publisher_account"], status, code_of(problem))

    # 5. Champ invalide
    status, _, problem, raw, _ = d.request("POST", BASE, {**application(secrets.token_hex(4)), "contact_email": "pas-un-email"})
    check("champ invalide refusé avec son pointeur, sans reprendre la valeur",
          status == 422 and "/contact_email" in [e["pointer"] for e in problem.get("errors", [])]
          and "pas-un-email" not in raw, status, code_of(problem))

    # 6. Consultation réservée au coordinateur
    status, _, problem, _, _ = d.request("GET", BASE)
    check("liste sans session refusée", status == 401, status, code_of(problem))
    status, _, problem, _, _ = d.request("GET", BASE, headers={"Authorization": f"Bearer {token}"})
    check("jeton de suivi refusé sur la liste du coordinateur", status == 401, status, code_of(problem))
    status, _, _, _, set_cookie = d.request("POST", "/api/v1/auth/login",
                                            {"username": args.coordinator, "password": password})
    if set_cookie:
        parsed = SimpleCookie()
        parsed.load(set_cookie)
        d.cookie = parsed[COOKIE].value
        secrets_seen.add(d.cookie)
    check("connexion du coordinateur", status == 204 and d.cookie, status)
    status, _, listed, _, _ = d.request("GET", BASE)
    items = (listed or {}).get("items", [])
    mine = [i for i in items if i["request_id"] == request_id]
    check("liste : la demande est en attente, une seule fois malgré le doublon",
          status == 200 and len(mine) == 1 and mine[0]["status"] == "pending"
          and sum(1 for i in items if i["legal_name"].startswith("Entreprise E2E " + run)) == 1, status)
    status, _, detail, raw, _ = d.request("GET", f"{BASE}/{request_id}")
    check("détail : identité, contact et clés visibles par le coordinateur, sans jeton de suivi",
          status == 200 and detail.get("contact_email") == body["contact_email"]
          and detail["encryption_key"]["fingerprint_sha256"] == body["encryption_key"]["fingerprint_sha256"]
          and "tracking" not in raw and token not in raw, status)

    # 7. Aucun droit ni exposition hors du coordinateur
    status, _, problem, _, _ = d.request("GET", "/api/v1/directory/organizations")
    check("annuaire non relayé par la passerelle du coordinateur", status in (401, 404), status, code_of(problem))
    status, _, problem, _, _ = participant.request("POST", BASE, application(secrets.token_hex(4)))
    check(f"passerelle {args.participant_org} : routes d'adhésion absentes", status == 404, status, code_of(problem))
    d.request("POST", "/api/v1/auth/logout")

    passed = sum(r["ok"] for r in results)
    print(f"\n{passed}/{len(results)} contrôles réussis")
    if args.report:
        report = {"story": "US-014", "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "path": f"127.0.0.1:{args.port} (Host org-d.localhost) -> Nginx -> gateway-org-d -> admin-org-d (HTTPS)",
                  "request_id": request_id, "passed": passed, "total": len(results), "checks": results}
        text = json.dumps(report, ensure_ascii=False, indent=2)
        if any(s and s in text for s in secrets_seen | {password}):
            print("rapport non écrit : un secret y figurerait")
            return 2
        Path(args.report).write_text(text + "\n", encoding="utf-8")
        print(f"rapport : {args.report}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
