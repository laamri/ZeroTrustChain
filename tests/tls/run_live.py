"""US-048 : frontal réel, navigateur avec CA NSS et sondes de ports privées.

Projet Docker éphémère ; backends synthétiques ; aucun secret, conteneur ou volume utilisateur modifié.
python tests/tls/run_live.py [--skip-browser]
"""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from support import ROOT, render

SUITE = Path(__file__).resolve().parent


def run(*args, capture=False):
    result = subprocess.run(list(args), cwd=ROOT, check=True, text=True, encoding="utf-8",
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout if capture else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-browser", action="store_true")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("recipe_tls", ROOT / "scripts/recipe_tls.py")
    tls = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tls)
    project = "ztc-us048-" + secrets.token_hex(4)
    with tempfile.TemporaryDirectory(prefix=project + "-") as temporary:
        directory = Path(temporary)
        certs = directory / "tls"
        tls.provision(certs, secrets.token_bytes(32))
        config = render(tls_dir=certs)
        edge = copy.deepcopy(config["services"]["gateway"])
        edge["image"] = project + "-edge"
        client_image = project + "-sharing"
        edge["ports"][0]["published"] = "0" # port hôte éphémère, listener interne inchangé.
        if os.name != "nt":
            edge["user"] = f"{os.getuid()}:{os.getgid()}"
        sharing = copy.deepcopy(config["services"]["sharing-org-a"])
        sharing["image"] = client_image
        build_file = directory / "build.json"
        build_file.write_text(json.dumps({"services": {"gateway": edge, "sharing-org-a": sharing},
                                         "networks": config["networks"], "volumes": config["volumes"]}), encoding="utf-8")
        # Construire les vrais Dockerfiles du dépôt ; aucun environnement local ne passe aux builds.
        run("docker", "compose", "-p", project, "-f", str(build_file), "build", "gateway", "sharing-org-a")
        mounts = ["--mount", f"type=bind,source={SUITE},target=/suite,readonly",
                  "--mount", f"type=bind,source={ROOT / 'scripts/recipe_tls.py'},target=/recipe/recipe_tls.py,readonly",
                  "-e", "PYTHONPATH=/opt/ztc:/app:/recipe"]
        run("docker", "run", "--rm", "--read-only", "--network", "none", "--tmpfs", "/tmp",
            *mounts, "--entrypoint", "python", client_image, "-m", "pytest", "-q", "-p", "no:cacheprovider", "/suite/exchange_client.py")

        networks = {name: {"internal": value.get("internal", False)} for name, value in config["networks"].items()}
        networks["db-private"] = {"internal": True}
        networks["besu-net"] = {"internal": True}
        definitions = {
            "gateway-org-a": (8000, "gateway-a", ["org-a", "api-a"]),
            "gateway-org-b": (8000, "gateway-b", ["org-b", "api-b"]),
            "gateway-org-d": (8000, "gateway-d", ["org-d", "api-d"]),
            "sharing-org-a": (8002, "sharing-a", ["org-a", "exchange-a"]),
            "sharing-org-b": (8002, "sharing-b", ["org-b", "exchange-b"]),
            "cti-org-a": (8001, "cti-a", ["org-a", "misp-a"]),
            "blockchain-org-a": (8003, "chain-a", ["org-a", "rpc-a"]),
            "misp-a": (8443, "misp-a", ["db-private", "misp-a"]),
            "db": (3306, "database", ["db-private"]),
            "redis": (6379, "cache", ["db-private"]),
            "node-a": (8545, "rpc", ["besu-net", "rpc-a"]),
        }
        services = {"gateway": edge}
        for name, (port, label, members) in definitions.items():
            services[name] = {"image": client_image, "entrypoint": ["python", "/suite/fixture.py", str(port), label],
                              "read_only": True, "tmpfs": ["/tmp"], "cap_drop": ["ALL"], "networks": members,
                              "healthcheck": {"test": ["CMD", "python", "-c",
                                  f"import socket; socket.create_connection(('127.0.0.1', {port}), timeout=1).close()"],
                                  "interval": "1s", "timeout": "2s", "retries": 10},
                              "volumes": [{"type": "bind", "source": str(SUITE), "target": "/suite", "read_only": True}]}
        compose_file = directory / "live.json"
        compose_file.write_text(json.dumps({"services": services, "networks": networks}), encoding="utf-8")
        compose = ["docker", "compose", "-p", project, "-f", str(compose_file)]
        try:
            run(*compose, "up", "-d", "--no-build", "--wait", "--wait-timeout", "60")
            targets = []
            edge_ip = None
            for name, service in services.items():
                container = run(*compose, "ps", "-q", name, capture=True).strip()
                inspection = json.loads(run("docker", "inspect", container, capture=True))[0]
                for network, values in inspection["NetworkSettings"]["Networks"].items():
                    if name == "gateway":
                        if network == project + "_frontend":
                            edge_ip = values["IPAddress"]
                    else:
                        targets.append([name, values["IPAddress"], definitions[name][0]])
            assert edge_ip
            base = ["docker", "run", "--rm", "--read-only", "--tmpfs", "/tmp", *mounts,
                    "--mount", f"type=bind,source={certs / 'trust'},target=/run/ztc/trust,readonly"]
            run(*base, "--network", project + "_frontend", "--add-host", f"org-a.localhost:{edge_ip}",
                "-e", "INTERNAL_TARGETS=" + json.dumps(targets), "--entrypoint", "python", client_image, "/suite/probe.py", "user")
            run(*base, "--network", project + "_exchange-a", "--entrypoint", "python", client_image, "/suite/probe.py", "exchange")
            if not args.skip_browser:
                browser_image = "ztc-us048-browser:local"
                run("docker", "build", "-f", str(SUITE / "Dockerfile.browser"), "-t", browser_image, str(SUITE))
                run(*base, "--network", project + "_frontend", "-e", f"EDGE_IP={edge_ip}",
                    "--entrypoint", "sh", browser_image, "/suite/browser.sh")
            print("US-048 : recette TLS/réseau réussie.", flush=True)
        except subprocess.CalledProcessError:
            # Le projet ne contient que des fixtures : garder les diagnostics avant nettoyage.
            run(*compose, "logs", "--no-color", "gateway")
            raise
        finally:
            # Ne cible que le nom aléatoire créé ci-dessus ; aucun volume réel dans ce projet.
            run(*compose, "down", "--volumes", "--remove-orphans")


if __name__ == "__main__":
    main()
