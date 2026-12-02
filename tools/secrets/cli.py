"""Provisionnement local, sans export de clés privées."""
from __future__ import annotations
import argparse, base64, hashlib, json, os, re, shutil, stat, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from eth_account import Account
ORGS=("A","B","C","D")
DEFAULT_ROOT=Path(os.environ.get("ZTC_SECRETS_DIR","~/.local/share/zerotrustchain/secrets")).expanduser()
PLACEHOLDER=re.compile(r"CHANGE_ME|REPLACE_ME|TEST_ONLY|DUMMY|PLACEHOLDER|YOUR_PRIVATE_KEY",re.I)
def now(): return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z")
def mode(path,value):
    if os.name=="posix": path.chmod(value)
def write_new(path,data,permissions=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,permissions)
    try:
        with os.fdopen(fd,"wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
    except Exception: path.unlink(missing_ok=True); raise
    mode(path,permissions)
def pubpem(key): return key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
def privpem(key): return key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def fp(data): return "0x"+hashlib.sha256(data).hexdigest()
def generate(org):
    rk=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    ek=ed25519.Ed25519PrivateKey.generate()
    tx,validator=Account.create(),Account.create()
    rp,ep=pubpem(rk),ek.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    rf,ef=fp(rp),fp(ep); created=now()
    manifest={"schema_version":1,"organization_code":org,
      "display_name":"Gouvernance / coordinateur" if org=="D" else f"Organisation {org}",
      "role":"governance" if org=="D" else "participant","org_id":"0x"+os.urandom(32).hex(),
      "created_at":created,"updated_at":created,"generated_publisher_account":tx.address,
      "keys":{"encryption":{"alg":"RSA-OAEP-256","modulus_bits":3072,"kid":"enc-"+rf[2:14],"fingerprint_sha256":rf},
      "request_signing":{"alg":"Ed25519","kid":"req-"+ef[2:14],"fingerprint_sha256":ef,
      "public_key":base64.urlsafe_b64encode(ep).rstrip(b"=").decode()},
      "transaction":{"alg":"secp256k1","address":tx.address},"validator":{"alg":"secp256k1"}}}
    private={"private/encryption_private.pem":privpem(rk),"private/request_signing_private.pem":privpem(ek),
      "private/transaction_private.hex":tx.key.hex().encode()+b"\n","private/validator_private.hex":validator.key.hex().encode()+b"\n"}
    public={"public/encryption_public.pem":rp,"public/request_signing_public.pem":pubpem(ek)}
    return manifest,private,public
def initialize(root:Path,org:str):
    if org not in ORGS: raise ValueError("Organisation inconnue.")
    root.mkdir(parents=True,exist_ok=True); mode(root,0o700); dest=root/org
    if dest.exists(): raise FileExistsError(f"{org}: secrets déjà initialisés ; aucune clé remplacée.")
    manifest,private,public=generate(org)
    temp=Path(tempfile.mkdtemp(prefix=f".{org}-init-",dir=root)); mode(temp,0o700)
    try:
        (temp/"private").mkdir(mode=0o700); (temp/"public").mkdir(mode=0o755)
        for p,data in private.items(): write_new(temp/p,data,0o600)
        for p,data in public.items(): write_new(temp/p,data,0o644)
        write_new(temp/"manifest.json",(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n").encode(),0o600)
        if dest.exists(): raise FileExistsError(f"{org}: secrets déjà initialisés.")
        os.rename(temp,dest)
    except Exception: shutil.rmtree(temp,ignore_errors=True); raise
    return manifest
def export_public(root:Path,orgs,endpoint):
    if not endpoint.startswith("https://"): raise ValueError("L'endpoint d'échange doit commencer par https://.")
    records=[]
    for org in orgs:
        m=json.loads((root/org/"manifest.json").read_text(encoding="utf-8")); k=m["keys"]
        pem=(root/org/"public/encryption_public.pem").read_text(encoding="ascii")
        records.append({"org_id":m["org_id"],"display_name":m["display_name"],"status":"pending",
          "publisher_account":None,"exchange_endpoint":endpoint,
          "encryption_keys":[{"kid":k["encryption"]["kid"],"alg":"RSA-OAEP-256","modulus_bits":3072,
            "public_key_pem":pem,"fingerprint_sha256":k["encryption"]["fingerprint_sha256"],"not_before":m["created_at"]}],
          "request_signing_keys":[{"kid":k["request_signing"]["kid"],"alg":"Ed25519",
            "public_key":k["request_signing"]["public_key"],"not_before":m["created_at"]}],
          "created_at":m["created_at"],"updated_at":m["updated_at"]})
    return {"organizations":records}
def check_one(root,org):
    d=root/org; errors=[]
    try: m=json.loads((d/"manifest.json").read_text(encoding="utf-8"))
    except Exception: return [f"{org}: manifeste absent ou illisible"]
    expected=("private/encryption_private.pem","private/request_signing_private.pem","private/transaction_private.hex",
      "private/validator_private.hex","public/encryption_public.pem","public/request_signing_public.pem")
    for rel in expected:
        p=d/rel
        if not p.is_file(): errors.append(f"{org}: fichier absent ({rel})"); continue
        try:
            raw=p.read_bytes()
            if not raw or PLACEHOLDER.search(raw.decode("ascii",errors="ignore")): errors.append(f"{org}: valeur absente ou factice ({rel})")
            if rel.startswith("private/") and os.name=="posix" and stat.S_IMODE(p.stat().st_mode)!=0o600:
                errors.append(f"{org}: permissions incorrectes ({rel}, 0600 requis)")
        except OSError: errors.append(f"{org}: fichier illisible ({rel})")
    if os.name=="posix" and (d/"private").is_dir() and stat.S_IMODE((d/"private").stat().st_mode)!=0o700:
        errors.append(f"{org}: permissions du répertoire privé incorrectes (0700 requis)")
    try:
        key=serialization.load_pem_private_key((d/expected[0]).read_bytes(),password=None)
        if not isinstance(key,rsa.RSAPrivateKey) or key.key_size!=3072: errors.append(f"{org}: clé RSA 3072 invalide")
    except Exception: errors.append(f"{org}: clé privée RSA invalide")
    try:
        key=serialization.load_pem_private_key((d/expected[1]).read_bytes(),password=None)
        if not isinstance(key,ed25519.Ed25519PrivateKey): errors.append(f"{org}: clé Ed25519 invalide")
    except Exception: errors.append(f"{org}: clé privée Ed25519 invalide")
    for name in ("transaction","validator"):
        try:
            raw=bytes.fromhex((d/f"private/{name}_private.hex").read_text().strip())
            if len(raw)!=32: raise ValueError()
            Account.from_key(raw)
        except Exception: errors.append(f"{org}: clé secp256k1 {name} invalide")
    try:
        if m["organization_code"]!=org or not re.fullmatch(r"0x[0-9a-f]{64}",m["org_id"]): errors.append(f"{org}: métadonnées invalides")
        if m["generated_publisher_account"].lower()!=m["keys"]["transaction"]["address"].lower(): errors.append(f"{org}: compte de publication incohérent")
    except (KeyError,TypeError): errors.append(f"{org}: métadonnées incomplètes")
    return errors
def check(root,orgs):
    errors=[]
    for org in orgs:
        if org not in ORGS: errors.append("Organisation inconnue.")
        elif not (root/org).is_dir(): errors.append(f"{org}: secrets non initialisés")
        else: errors.extend(check_one(root,org))
    return errors
def parser():
    p=argparse.ArgumentParser(description="Provisionnement local des secrets ZeroTrustChain.")
    s=p.add_subparsers(dest="cmd",required=True)
    i=s.add_parser("init-secrets"); i.add_argument("--root",type=Path,default=DEFAULT_ROOT)
    g=i.add_mutually_exclusive_group(required=True); g.add_argument("--org",choices=ORGS); g.add_argument("--all",action="store_true")
    e=s.add_parser("export-public"); e.add_argument("--root",type=Path,default=DEFAULT_ROOT)
    e.add_argument("--org",choices=ORGS,action="append"); e.add_argument("--exchange-endpoint",required=True); e.add_argument("--output",type=Path)
    c=s.add_parser("check-secrets"); c.add_argument("--root",type=Path,default=DEFAULT_ROOT); c.add_argument("--org",choices=ORGS,action="append")
    return p
def main(argv=None):
    a=parser().parse_args(argv); root=a.root.expanduser()
    try:
        if a.cmd=="init-secrets":
            for org in (list(ORGS) if a.all else [a.org]):
                m=initialize(root,org); print(f"{org}: initialisation réussie — adresse générée {m['generated_publisher_account']}")
        elif a.cmd=="export-public":
            data=json.dumps(export_public(root,a.org or list(ORGS),a.exchange_endpoint),indent=2,ensure_ascii=False)+"\n"
            if a.output:
                a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(data,encoding="utf-8"); mode(a.output,0o644)
                print(f"Inventaire public exporté : {a.output}")
            else: sys.stdout.write(data)
        else:
            errors=check(root,a.org or list(ORGS))
            if errors:
                for err in errors: print("ÉCHEC:",err,file=sys.stderr)
                print(f"Contrôle échoué ({len(errors)} problème(s)); aucune valeur secrète affichée.",file=sys.stderr); return 1
            print("Contrôle réussi : clés et permissions conformes. Aucune valeur secrète affichée.")
        return 0
    except (OSError,ValueError,KeyError) as exc: print(f"ERREUR: {exc}",file=sys.stderr); return 1
if __name__=="__main__": raise SystemExit(main())
