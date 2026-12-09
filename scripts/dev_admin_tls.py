"""Certificat TLS de développement du service admin du coordinateur (pile Compose, US-014).

Exécuté une fois par le conteneur `admin-tls-init` avant `admin-org-d` et `gateway-org-d` :

- crée une autorité jetable, signe un certificat serveur pour `admin-org-d` et `localhost`, puis
  oublie la clé privée de l'autorité : aucun autre certificat ne pourra être signé ;
- écrit `server.pem` et `server.key` dans le volume TLS du service admin (lecture par l'UID 10001) ;
- écrit seulement `ca.pem` dans le volume lu par la passerelle, qui vérifie ainsi le service admin.

Rien n'est écrit dans le dépôt. Un certificat encore valable plus de 7 jours est conservé.
Usage hors développement interdit : fournir les certificats du laboratoire (voir services/admin/README.md).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALIDITY = timedelta(days=30)
RENEW_BEFORE = timedelta(days=7)
SERVICE_UID = 10001


def still_valid(server: Path, ca: Path) -> bool:
    if not server.is_file() or not ca.is_file():
        return False
    cert = x509.load_pem_x509_certificate(server.read_bytes())
    return cert.not_valid_after_utc - datetime.now(timezone.utc) > RENEW_BEFORE


def name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZeroTrustChain dev"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common)])


def write(path: Path, data: bytes, mode: int, owner: int | None) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, mode)
    if owner is not None:
        os.chown(tmp, owner, owner)
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tls-dir", type=Path, required=True, help="volume TLS du service admin")
    parser.add_argument("--ca-dir", type=Path, required=True, help="volume de l'autorité, lu par la passerelle")
    parser.add_argument("--host", action="append", default=["admin-org-d", "localhost"])
    args = parser.parse_args()
    server_pem, server_key, ca_pem = args.tls_dir / "server.pem", args.tls_dir / "server.key", args.ca_dir / "ca.pem"
    if still_valid(server_pem, ca_pem):
        print("certificat de développement admin conservé")
        return 0

    now = datetime.now(timezone.utc) - timedelta(minutes=5)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(name("ZeroTrustChain dev admin CA"))
          .issuer_name(name("ZeroTrustChain dev admin CA")).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + VALIDITY)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    names = [x509.DNSName(h) for h in dict.fromkeys(args.host)] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (x509.CertificateBuilder().subject_name(name("admin-org-d")).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + VALIDITY)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    owner = SERVICE_UID if os.name == "posix" and os.geteuid() == 0 else None
    write(server_key, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()), 0o600, owner)
    write(server_pem, cert.public_bytes(serialization.Encoding.PEM), 0o644, owner)
    write(ca_pem, ca.public_bytes(serialization.Encoding.PEM), 0o644, None)
    print("certificat de développement admin créé (30 jours)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
