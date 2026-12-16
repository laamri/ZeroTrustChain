"""US-048 : autorité locale chiffrée et certificats du laboratoire, sans abonnement.

La clé de CA reste dans authority/ (jamais montée dans un conteneur).
Les renouvellements conservent les clés serveur et remplacent les certificats atomiquement.
Python 3.12+ et cryptography (requirements-ci.txt).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import os
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOSTS = {
    "edge": ("org-a.localhost", "org-b.localhost", "org-d.localhost", "exchange-a.localhost",
             "exchange-b.localhost", "localhost"),
    "misp-a": ("misp-a",),
    "misp-b": ("misp-b",),
}
LEAF_DAYS = 90


def private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        # chmod ne protège pas les ACL Windows. Les descendants héritent uniquement de ces droits.
        identity = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip()
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
                        f"{identity}:(OI)(CI)F", "SYSTEM:(OI)(CI)F"],
                       capture_output=True, check=True)
    else:
        path.chmod(0o700)


def write(path: Path, data: bytes, mode: int) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(temporary, flags, mode), "wb") as stream:
        stream.write(data)
    temporary.chmod(mode)
    temporary.replace(path)


def issue(directory: Path, ca: x509.Certificate, ca_key, now: datetime, *, renew: bool) -> int:
    if now + timedelta(days=LEAF_DAYS) >= ca.not_valid_after_utc:
        raise ValueError("CA trop proche de son expiration : préparer une nouvelle autorité et distribuer sa confiance.")
    count = 0
    for service, hosts in HOSTS.items():
        target = directory / "servers" / service
        if renew:
            key = serialization.load_pem_private_key((target / "key.pem").read_bytes(), password=None)
        else:
            private_directory(target)
            key = ec.generate_private_key(ec.SECP256R1())
            write(target / "key.pem", key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o600)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=LEAF_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        write(target / "cert.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644)
        count += 1
    return count


def provision(directory: Path, password: bytes, *, renew: bool = False, now: datetime | None = None) -> int:
    if len(password) < 16:
        raise ValueError("La phrase secrète de CA doit contenir au moins 16 octets.")
    directory = directory.resolve()
    now = now or datetime.now(timezone.utc)
    authority, trust = directory / "authority", directory / "trust"
    if renew:
        ca = x509.load_pem_x509_certificate((trust / "ca.pem").read_bytes())
        ca_key = serialization.load_pem_private_key((authority / "ca.key.pem").read_bytes(), password=password)
        if ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != (
                ca_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
            raise ValueError("La clé de CA ne correspond pas au certificat.")
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or now < ca.not_valid_before_utc:
            raise ValueError("Autorité locale invalide.")
        # Valider toutes les clés avant le premier remplacement ; pas de nouvelle CA implicite.
        for service in HOSTS:
            key = serialization.load_pem_private_key((directory / "servers" / service / "key.pem").read_bytes(), password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
                raise ValueError("Clé serveur invalide.")
    else:
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        private_directory(directory)
        private_directory(authority)
        private_directory(trust)
        # Ce sous-répertoire ne contient que le certificat PUBLIC ; les clients non-root le lisent.
        if os.name != "nt":
            trust.chmod(0o755)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ZeroTrustChain recipe local CA")])
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
              .not_valid_after(now + timedelta(days=730))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                  data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                  encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        write(authority / "ca.key.pem", ca_key.private_bytes(serialization.Encoding.PEM,
              serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)), 0o600)
        write(trust / "ca.pem", ca.public_bytes(serialization.Encoding.PEM), 0o644)
    return issue(directory, ca, ca_key, now, renew=renew)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "renew"])
    parser.add_argument("--directory", type=Path, default=Path(".secrets/recipe-tls"))
    parser.add_argument("--password-file", type=Path, help="Fichier protégé, hors Git ; sinon saisie masquée.")
    args = parser.parse_args()
    try:
        password = (args.password_file.read_bytes().rstrip(b"\r\n") if args.password_file else
                    getpass.getpass("Phrase secrète de la CA locale : ").encode("utf-8"))
        count = provision(args.directory, password, renew=args.action == "renew")
    except (OSError, ValueError, TypeError, EOFError, subprocess.SubprocessError):
        print("Échec du provisionnement TLS : vérifier le répertoire, les droits, la CA et sa phrase secrète.", file=sys.stderr)
        return 1
    print(f"TLS recette : {count} certificats {'renouvelés' if args.action == 'renew' else 'créés'} ; clés privées conservées localement.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
