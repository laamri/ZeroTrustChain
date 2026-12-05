"""Cross-platform launcher for the coordinator directory, including Windows '&' paths."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("test")
    serve = commands.add_parser("serve")
    serve.add_argument("--tls-cert-file", type=Path, required=True)
    serve.add_argument("--tls-key-file", type=Path, required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8444)
    args = parser.parse_args()
    env = os.environ.copy()
    entries = [ROOT / "services/admin", ROOT / "libs/ztc_auth", ROOT / "libs/ztc_chain", ROOT / "tools/contracts"]
    env["PYTHONPATH"] = os.pathsep.join(map(str, entries)) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if args.command == "test":
        command = [sys.executable, "-m", "unittest", "discover", "-s", "services/admin/tests", "-v"]
    else:
        if not args.tls_cert_file.is_file() or not args.tls_key_file.is_file():
            parser.error("TLS certificate and private-key files must exist")
        command = [sys.executable, "-m", "uvicorn", "app.main:create_app", "--factory", "--host", args.host,
                   "--port", str(args.port), "--ssl-certfile", str(args.tls_cert_file.resolve()),
                   "--ssl-keyfile", str(args.tls_key_file.resolve()), "--no-proxy-headers", "--no-access-log"]
    return subprocess.run(command, cwd=ROOT, env=env, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
