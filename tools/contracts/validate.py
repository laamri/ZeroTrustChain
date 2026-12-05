"""Valide Docs/contracts/v1 et écrit reports/contracts-validation.md.

    python tools/contracts/validate.py          # code retour 0 si tout passe

Contrôles :
  1. méta-validité des schémas JSON (draft 2020-12)
  2. exemples valides acceptés / invalides refusés (avec vérification de format)
  3. contrats OpenAPI valides, toutes les $ref résolues
  4. propriété des routes : une route = un seul service, un préfixe = un seul service
  5. vecteurs crypto recalculés (paquet CTI1, enveloppes, signatures, rejeu, horloge)
  6. cohérence exemples ↔ vecteurs
  7. absence de clé privée hors fixtures TEST-ONLY
  8. matrice des rôles (role-matrix.v1.json) identique aux x-roles OpenAPI (US-009)
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import traceback
from datetime import datetime, timezone

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate as oas_validate
from referencing import Registry, Resource

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import ctishare_crypto as cc  # noqa: E402
from repository_files import source_files  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
V1 = ROOT / "Docs/contracts/v1"
REPORT = ROOT / "reports/contracts-validation.md"
results: list[tuple[str, str, bool, str]] = []


def check(section: str, name: str, fn):
    try:
        detail = fn()
        detail = "" if detail in (None, True) else str(detail)
        results.append((section, name, True, detail))
    except Exception as e:  # noqa: BLE001
        msg = f"{type(e).__name__}: {e}".splitlines()[0][:240]
        results.append((section, name, False, msg))
        if "-v" in sys.argv:
            traceback.print_exc()


# ------------------------------------------------------------------ 1. schémas
schemas = {p.name.removesuffix(".schema.json"): json.loads(p.read_text(encoding="utf-8")) for p in sorted((V1 / "schemas").glob("*.schema.json"))}
registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in schemas.values()])


def validator(name):
    return Draft202012Validator(schemas[name], registry=registry, format_checker=FormatChecker())


for n, s in schemas.items():
    check("1. Schémas", f"{n}.schema.json", lambda s=s: Draft202012Validator.check_schema(s))

# ------------------------------------------------------------------ 2. exemples
names_by_len = sorted(schemas, key=len, reverse=True)


def schema_for(example: pathlib.Path) -> str:
    stem = example.stem
    for n in names_by_len:
        if stem == n or stem.startswith(n + "-"):
            return n
    raise LookupError(f"aucun schéma pour {example.name}")


def must_pass(p):
    n = schema_for(p)
    errs = sorted(validator(n).iter_errors(json.loads(p.read_text(encoding="utf-8"))), key=str)
    if errs:
        raise AssertionError(f"{n}: {errs[0].message[:150]} @ {list(errs[0].absolute_path)}")
    return n


def must_fail(p):
    n = schema_for(p)
    errs = list(validator(n).iter_errors(json.loads(p.read_text(encoding="utf-8"))))
    if not errs:
        raise AssertionError(f"{n}: accepté alors qu'il devrait être refusé")
    why = p.with_suffix(".why.txt")
    return f"{n} refusé ({len(errs)} erreur(s)) — {why.read_text(encoding='utf-8').strip() if why.exists() else ''}"


for p in sorted((V1 / "examples/valid").glob("*.json")):
    check("2. Exemples valides", p.name, lambda p=p: must_pass(p))
for p in sorted((V1 / "examples/invalid").glob("*.json")):
    check("2. Exemples invalides", p.name, lambda p=p: must_fail(p))
covered = {schema_for(p) for p in (V1 / "examples/valid").glob("*.json")} | {"common"}
check("2. Exemples valides", "couverture : chaque objet a un exemple valide",
      lambda: (_ for _ in ()).throw(AssertionError(f"sans exemple : {sorted(set(schemas) - covered)}")) if set(schemas) - covered else "tous couverts")
covered_bad = {schema_for(p) for p in (V1 / "examples/invalid").glob("*.json")} | {"common"}
check("2. Exemples invalides", "couverture : chaque objet a un exemple invalide",
      lambda: (_ for _ in ()).throw(AssertionError(f"sans contre-exemple : {sorted(set(schemas) - covered_bad)}")) if set(schemas) - covered_bad else "tous couverts")

# ------------------------------------------------------------------ 3-4. OpenAPI
specs = {p.name: yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((V1 / "openapi").glob("*.openapi.yaml"))}


def resolve_pointer(doc, pointer):
    node = doc
    for part in [x.replace("~1", "/").replace("~0", "~") for x in pointer.lstrip("/").split("/") if x]:
        node = node[part]
    return node


def iter_refs(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                yield v
            else:
                yield from iter_refs(v)
    elif isinstance(node, list):
        for v in node:
            yield from iter_refs(v)


def check_refs(fname, spec):
    n = 0
    for r in iter_refs(spec):
        target, _, frag = r.partition("#")
        doc = spec if not target else json.loads((V1 / "openapi" / target).resolve().read_text(encoding="utf-8"))
        resolve_pointer(doc, frag)
        n += 1
    return f"{n} $ref résolues"


for fname, spec in specs.items():
    check("3. OpenAPI", f"{fname} conforme OpenAPI 3.1",
          lambda f=fname, s=spec: oas_validate(s, base_uri=(V1 / "openapi" / f).as_uri()))
    check("3. OpenAPI", f"{fname} références", lambda f=fname, s=spec: check_refs(f, s))

METHODS = {"get", "post", "put", "patch", "delete"}


def ownership():
    routes, prefixes, op_ids = {}, {}, {}
    for fname, spec in specs.items():
        svc = spec["info"]["x-owner-service"]
        for path, item in spec["paths"].items():
            prefix = "/".join(path.split("/")[:4]) if path.startswith("/api/") else "/".join(path.split("/")[:3])
            if prefixes.setdefault(prefix, svc) != svc:
                raise AssertionError(f"préfixe {prefix} revendiqué par {prefixes[prefix]} et {svc}")
            for m, o in item.items():
                if m not in METHODS:
                    continue
                key = f"{m.upper()} {path}"
                if key in routes:
                    raise AssertionError(f"{key} défini deux fois ({routes[key]} / {fname})")
                routes[key] = fname
                if o["operationId"] in op_ids:
                    raise AssertionError(f"operationId dupliqué : {o['operationId']}")
                op_ids[o["operationId"]] = fname
                if "x-roles" not in o:
                    raise AssertionError(f"{key} sans x-roles")
    return f"{len(routes)} routes, {len(prefixes)} préfixes, propriétaire unique"


check("4. Propriété des API", "une route = un service ; un préfixe = un service", ownership)

# api-owners.md doit refléter exactement les contrats (SCRUM-70) : chaque route, son
# propriétaire, son fichier et ses x-roles ; chaque préfixe dans la table des préfixes.
OWNERS_MD = V1 / "api-owners.md"
ROUTE_ROW = re.compile(r"^\| `(GET|POST|PUT|PATCH|DELETE) ([^`]+)` \| \*\*(\w+)\*\* \| ([\w.-]+) \| ([^|]+) \|", re.M)
PREFIX_ROW = re.compile(r"^\| ((?:`[^`]+`(?:, )?)+) \| \*\*(\w+)\*\* \| ([\w.-]+) \|\s*$", re.M)


def route_prefix(path: str) -> str:
    return "/".join(path.split("/")[:4]) if path.startswith("/api/") else "/".join(path.split("/")[:3])


def owners_consistent(spec_map: dict, text: str) -> str:
    expected, prefixes = {}, {}
    for fname, spec in spec_map.items():
        svc = spec["info"]["x-owner-service"]
        for path, item in spec["paths"].items():
            prefixes[route_prefix(path)] = (svc, fname)
            for m, o in item.items():
                if m in METHODS:
                    expected[f"{m.upper()} {path}"] = (svc, fname, ", ".join(o["x-roles"]))
    documented = {}
    for method, path, svc, fname, roles in ROUTE_ROW.findall(text):
        key = f"{method} {path}"
        if key in documented:
            raise AssertionError(f"api-owners.md : {key} listée deux fois")
        documented[key] = (svc, fname, roles.strip())
    missing = sorted(set(expected) - set(documented))
    extra = sorted(set(documented) - set(expected))
    if missing or extra:
        raise AssertionError(f"api-owners.md : routes absentes {missing[:5]}, routes hors contrat {extra[:5]}")
    wrong = [k for k in expected if expected[k] != documented[k]]
    if wrong:
        k = wrong[0]
        raise AssertionError(f"api-owners.md : {k} = {documented[k]} au lieu de {expected[k]}")
    doc_prefixes = {}
    for cells, svc, fname in PREFIX_ROW.findall(text):
        for p in re.findall(r"`([^`]+)`", cells):
            doc_prefixes[p] = (svc, fname)
    if doc_prefixes != prefixes:
        diff = sorted(set(doc_prefixes.items()) ^ set(prefixes.items()))
        raise AssertionError(f"api-owners.md : table des préfixes ≠ contrats {diff[:4]}")
    return f"{len(expected)} routes et {len(prefixes)} préfixes documentés"


def expect_assertion(fn, what):
    try:
        fn()
    except AssertionError:
        return f"refusé : {what}"
    raise AssertionError(f"accepté à tort : {what}")


owners_text = OWNERS_MD.read_text(encoding="utf-8").replace("\r\n", "\n")
check("4. Propriété des API", "api-owners.md = contrats (routes, rôles, préfixes)", lambda: owners_consistent(specs, owners_text))
check("4. Propriété des API", "api-owners.md : route manquante détectée",
      lambda: expect_assertion(lambda: owners_consistent(specs, owners_text.replace("| `GET /internal/sharing/health`", "| x")),
                               "ligne GET /internal/sharing/health retirée"))
check("4. Propriété des API", "api-owners.md : mauvais propriétaire détecté",
      lambda: expect_assertion(lambda: owners_consistent(specs, re.sub(r"(`GET /internal/chain/health` \| )\*\*blockchain\*\*", r"\1**sharing**", owners_text)),
                               "GET /internal/chain/health attribuée à sharing"))
check("4. Propriété des API", "api-owners.md : préfixe manquant détecté",
      lambda: expect_assertion(lambda: owners_consistent(specs, owners_text.replace(", `/internal/chain` |", " |")),
                               "préfixe /internal/chain retiré"))

# Routes de santé : même corps commun ServiceHealth, servies sans jeton (contrôles Docker).
HEALTH_SERVICES = {"/internal/gateway/health": "gateway", "/internal/cti/health": "cti",
                   "/internal/sharing/health": "sharing", "/internal/chain/health": "blockchain"}
CONTRACT_BASE = "https://contracts.zerotrustchain.local/v1/openapi/"


def absolutize(node, base):
    from urllib.parse import urljoin
    if isinstance(node, dict):
        return {k: (urljoin(base, v) if k == "$ref" and isinstance(v, str) else absolutize(v, base)) for k, v in node.items()}
    if isinstance(node, list):
        return [absolutize(v, base) for v in node]
    return node


def health_validator(path: str) -> Draft202012Validator:
    fname = next(f for f, s in specs.items() if path in s["paths"])
    op = specs[fname]["paths"][path]["get"]
    schema = op["responses"]["200"]["content"]["application/json"]["schema"]
    return Draft202012Validator(absolutize(schema, CONTRACT_BASE + fname), registry=registry, format_checker=FormatChecker())


def health_contracts() -> str:
    found = {p for s in specs.values() for p in s["paths"] if p.endswith("/health")}
    if found != set(HEALTH_SERVICES):
        raise AssertionError(f"routes de santé {sorted(found)} ≠ {sorted(HEALTH_SERVICES)}")
    for path, svc in HEALTH_SERVICES.items():
        fname = next(f for f, s in specs.items() if path in s["paths"])
        op = specs[fname]["paths"][path]["get"]
        if specs[fname]["info"]["x-owner-service"] != svc or op.get("x-roles") != ["service:*"] or op.get("security") != []:
            raise AssertionError(f"{path} : propriétaire, x-roles [service:*] ou security [] incorrects")
        v = health_validator(path)
        body = {"service": svc, "status": "ok", "organization": "org-a"}
        errs = list(v.iter_errors(body))
        if errs:
            raise AssertionError(f"{path} refuse le corps réel du service : {errs[0].message}")
    return f"{len(HEALTH_SERVICES)} routes, corps ServiceHealth, sans jeton"


def health_rejects() -> str:
    good = {"status": "ok", "organization": "org-a"}
    bad_bodies = {
        "organization absente": lambda svc: {"service": svc, "status": "ok"},
        "statut ≠ ok": lambda svc: {**good, "service": svc, "status": "degraded"},
        "champ en trop": lambda svc: {**good, "service": svc, "secret": "x"},
        "organisation mal formée": lambda svc: {"service": svc, "status": "ok", "organization": "../org"},
        "autre service": lambda svc: {**good, "service": "gateway" if svc != "gateway" else "cti"},
    }
    n = 0
    for path, svc in HEALTH_SERVICES.items():
        v = health_validator(path)
        for why, make in bad_bodies.items():
            if v.is_valid(make(svc)):
                raise AssertionError(f"{path} accepte un corps invalide ({why})")
            n += 1
    return f"{n} corps invalides refusés"


check("4. Propriété des API", "routes de santé : contrat commun ServiceHealth", health_contracts)
check("4. Propriété des API", "routes de santé : corps invalides refusés", health_rejects)

# ------------------------------------------------------------------ 5. vecteurs crypto
from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import load_pem_private_key  # noqa: E402

VEC = V1 / "crypto/vectors"
pk = json.loads((VEC / "packet-v1.json").read_text(encoding="utf-8"))
sg = json.loads((VEC / "request-signing-v1.json").read_text(encoding="utf-8"))
inp, der = pk["inputs"], pk["derived"]
KEY, NONCE = bytes.fromhex(inp["aes_key_hex"]), bytes.fromhex(inp["nonce_hex"])
BLOB = cc.b64u_dec(der["file_b64"])
AAD = cc.package_aad(inp["publication_id"], inp["version"], inp["producer_org_id"])
priv = {o: load_pem_private_key((VEC / v["private_pem"]).read_bytes(), None) for o, v in pk["test_keys"].items()}


def expect_raise(exc, fn):
    try:
        fn()
    except exc:
        return f"rejeté ({exc.__name__})"
    raise AssertionError("aucune erreur levée")


def eq(a, b, what):
    if a != b:
        raise AssertionError(f"{what} différent")
    return f"{what} identique"


check("5. Crypto — paquet", "JCS du clair", lambda: eq(cc.sha256_hex(cc.canonical_json(inp["plaintext_object"])), der["plaintext_jcs_utf8_sha256"], "SHA-256 du clair"))
check("5. Crypto — paquet", "AAD canonique", lambda: eq(AAD.decode(), der["aad"], "AAD"))
check("5. Crypto — paquet", "chiffrement reproductible (clé/nonce fixes)",
      lambda: eq(cc.seal_package(cc.canonical_json(inp["plaintext_object"]), KEY, NONCE, AAD), BLOB, "fichier CTI1"))
check("5. Crypto — paquet", "empreinte du fichier exact", lambda: eq(cc.package_ciphertext_hash(BLOB), der["ciphertext_sha256"], "ciphertext_sha256"))
check("5. Crypto — paquet", "format : magic CTI1 + nonce 12 + tag 16",
      lambda: eq((BLOB[:4], len(BLOB)), (b"CTI1", 4 + 12 + der["plaintext_len"] + 16), "structure"))
for e in pk["envelopes"]:
    org = next(o for o, v in json.loads((VEC / "fixture-ids.json").read_text(encoding="utf-8"))["orgs"].items() if v == e["org_id"])
    check("5. Crypto — enveloppes", f"déballage RSA-OAEP-256 pour {org}",
          lambda e=e, org=org: eq(cc.unwrap_key(priv[org], cc.b64u_dec(e["wrapped_key"]), e["oaep_label"].encode()), KEY, "clé AES"))
check("5. Crypto — paquet", "déchiffrement + contexte lié",
      lambda: eq(json.loads(cc.open_package(BLOB, KEY, AAD)), inp["plaintext_object"], "clair"))
check("5. Crypto — paquet", "clair conforme à plaintext.schema.json",
      lambda: list(validator("plaintext").iter_errors(json.loads(cc.open_package(BLOB, KEY, AAD)))) == [] or (_ for _ in ()).throw(AssertionError("non conforme")))
neg = {n["id"]: n for n in pk["negative_cases"]}
t = cc.b64u_dec(neg["NEG-PKT-01"]["file_b64"])
check("5. Crypto — négatifs", "NEG-PKT-01 octet modifié → empreinte différente",
      lambda: "HASH_MISMATCH" if cc.package_ciphertext_hash(t) != der["ciphertext_sha256"] else (_ for _ in ()).throw(AssertionError("même hash")))
check("5. Crypto — négatifs", "NEG-PKT-01 octet modifié → tag GCM invalide", lambda: expect_raise(InvalidTag, lambda: cc.open_package(t, KEY, AAD)))
check("5. Crypto — négatifs", "NEG-PKT-02 mauvaise version dans l'AAD",
      lambda: expect_raise(InvalidTag, lambda: cc.open_package(BLOB, KEY, neg["NEG-PKT-02"]["aad"].encode())))
envB = next(e for e in pk["envelopes"] if e["oaep_label"].endswith(json.loads((VEC / "fixture-ids.json").read_text(encoding="utf-8"))["orgs"]["B"]))
check("5. Crypto — négatifs", "NEG-PKT-03 enveloppe de B avec le label de C",
      lambda: expect_raise(ValueError, lambda: cc.unwrap_key(priv["B"], cc.b64u_dec(envB["wrapped_key"]), neg["NEG-PKT-03"]["oaep_label"].encode())))
check("5. Crypto — négatifs", "NEG-PKT-03b enveloppe de B ouverte avec la clé de C",
      lambda: expect_raise(ValueError, lambda: cc.unwrap_key(priv["C"], cc.b64u_dec(envB["wrapped_key"]), envB["oaep_label"].encode())))
check("5. Crypto — négatifs", "NEG-PKT-04 aucune enveloppe pour C",
      lambda: "aucune" if all(e["org_id"] != neg["NEG-PKT-04"]["org_id"] for e in pk["envelopes"]) else (_ for _ in ()).throw(AssertionError("enveloppe C présente")))

ed = {o: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(k["seed_hex_TEST_ONLY"])) for o, k in sg["keys"].items()}
req = dict(sg["request"]); req["body"] = req["body"].encode()
SIG = sg["headers"]["CTI-Share-Signature"]
check("5. Crypto — signature", "chaîne canonique", lambda: eq(cc.signing_string(**req).decode(), sg["signing_string"], "chaîne signée"))
check("5. Crypto — signature", "Ed25519 déterministe", lambda: eq(cc.sign_request(ed["B"], **req), SIG, "signature"))
check("5. Crypto — signature", "vérification avec la clé publique de B", lambda: cc.verify_request(ed["B"].public_key(), SIG, **req) or "valide")
for n in sg["negative_cases"]:
    if "change" in n and "now" not in n:
        r = {**req, **n["change"]}
        check("5. Crypto — négatifs", f"{n['id']} {n['what']}",
              lambda r=r: expect_raise(InvalidSignature, lambda: cc.verify_request(ed["B"].public_key(), SIG, **r)))
    elif n.get("signer"):
        forged = cc.sign_request(ed[n["signer"]], **req)
        check("5. Crypto — négatifs", f"{n['id']} {n['what']}",
              lambda f=forged: expect_raise(InvalidSignature, lambda: cc.verify_request(ed["B"].public_key(), f, **req)))
    elif "now" in n:
        check("5. Crypto — négatifs", f"{n['id']} {n['what']}",
              lambda n=n: expect_raise(PermissionError, lambda: cc.check_freshness(n["change"]["date"], n["now"])))
    else:
        def replay():
            cache = cc.ReplayCache()
            cache.check_and_store(req["org_id"], req["nonce"])
            return expect_raise(PermissionError, lambda: cache.check_and_store(req["org_id"], req["nonce"]))
        check("5. Crypto — négatifs", f"{n['id']} {n['what']}", replay)
check("5. Crypto — signature", "fraîcheur : date du vecteur acceptée à t0", lambda: cc.check_freshness(req["date"], req["date"]) or "acceptée")

# ------------------------------------------------------------------ 6. cohérence
ex = lambda n: json.loads((V1 / f"examples/valid/{n}.json").read_text(encoding="utf-8"))  # noqa: E731
check("6. Cohérence", "package.json ↔ vecteur", lambda: eq((ex("package")["ciphertext_sha256"], ex("package")["ciphertext_size"]), (der["ciphertext_sha256"], der["file_len"]), "empreinte et taille"))
check("6. Cohérence", "publication.json ↔ vecteur", lambda: eq(ex("publication")["ciphertext_hash"], der["ciphertext_sha256"], "empreinte on-chain"))
check("6. Cohérence", "import.json ↔ vecteur", lambda: eq(ex("import")["verification"]["computed_sha256"], der["ciphertext_sha256"], "empreinte recalculée"))
check("6. Cohérence", "request-signature.json ↔ vecteur", lambda: eq(ex("request-signature")["signature"], SIG, "signature"))
check("6. Cohérence", "organization.json ↔ clé de test A",
      lambda: eq(ex("organization")["encryption_keys"][0]["fingerprint_sha256"], cc.public_key_fingerprint(priv["A"].public_key()), "empreinte de clé"))


# ------------------------------------------------------------------ 7. secrets
def secret_scan():
    bad = []
    for p in source_files(ROOT):
        if not p.is_file() or ".git" in p.parts or p.suffix in {".pyc"}:
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", txt) and not p.name.startswith("TEST-ONLY-"):
            bad.append(str(p.relative_to(ROOT)))
        if re.search(r"(?i)(misp[_-]?api[_-]?key|authkey)\s*[:=]\s*['\"]?[A-Za-z0-9]{40}", txt):
            bad.append(str(p.relative_to(ROOT)))
    if bad:
        raise AssertionError(f"secret potentiel : {bad}")
    return "seules les fixtures TEST-ONLY-* contiennent une clé privée"


check("7. Secrets", "aucune clé privée réelle ni clé API", secret_scan)

# ------------------------------------------------------------------ 8. matrice des rôles
import gen_role_matrix as grm  # noqa: E402

CRLF, LF = chr(13) + chr(10), chr(10)


def role_matrix_in_sync():
    expected = grm.build()
    current = json.loads(grm.JSON_OUT.read_text(encoding="utf-8"))
    if current != expected:
        raise AssertionError("role-matrix.v1.json diverge des x-roles : lancer python tools/contracts/gen_role_matrix.py")
    if grm.MD_OUT.read_text(encoding="utf-8").replace(CRLF, LF) != grm.render_markdown(expected):
        raise AssertionError("role-matrix.md obsolète : lancer python tools/contracts/gen_role_matrix.py")
    return f"{len(expected['operations'])} opérations, version {expected['version']}"


def role_matrix_roles():
    m = json.loads(grm.JSON_OUT.read_text(encoding="utf-8"))
    if m["roles"] != schemas["common"]["$defs"]["Role"]["enum"] or m["default"] != "deny":
        raise AssertionError("rôles ou politique par défaut incohérents")
    return "rôles = common.Role, refus par défaut"


check("8. Matrice des rôles", "role-matrix.v1.json = x-roles OpenAPI", role_matrix_in_sync)
check("8. Matrice des rôles", "rôles connus et refus par défaut", role_matrix_roles)

# ------------------------------------------------------------------ rapport
ok = sum(r[2] for r in results)
now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
lines = ["# Rapport de validation des contrats CTI-SHARE v1", "",
         f"Généré par `python tools/contracts/validate.py` le {now}.", "",
         f"**Résultat : {ok}/{len(results)} contrôles réussis** — {'✅ conforme' if ok == len(results) else '❌ échecs à corriger'}", ""]
section = None
for sec, name, passed, detail in results:
    if sec != section:
        lines += ["", f"## {sec}", "", "| Contrôle | Résultat | Détail |", "|---|---|---|"]
        section = sec
    lines.append(f"| {name} | {'✅' if passed else '❌'} | {detail.replace('|', '/')} |")
REPORT.parent.mkdir(exist_ok=True)
REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
for sec, name, passed, detail in results:
    if not passed:
        print(f"ÉCHEC [{sec}] {name}: {detail}")
print(f"{ok}/{len(results)} contrôles réussis — rapport : {REPORT.relative_to(ROOT)}")
sys.exit(0 if ok == len(results) else 1)
