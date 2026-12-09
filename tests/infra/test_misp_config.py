"""Validate MISP's rendered deployment contract without starting containers."""
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MISP = ROOT / "infra/misp"
REQUIRED = ("ADMIN_PASSWORD", "MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD", "REDIS_PASSWORD")
COMPONENTS = {"mail": "mail", "redis": "cache", "db": "database", "misp-core": "core",
              "misp-nginx": "nginx", "misp-modules": "modules", "misp-guard": "guard"}


@unittest.skipUnless(shutil.which("docker"), "Docker Compose CLI required; no daemon needed")
class MispConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.configs = {}
        for side in ("a", "b"):
            result, _ = cls.render(side)
            if result.returncode:
                raise AssertionError("MISP configuration failed: " + result.stderr)
            cls.configs[side] = json.loads(result.stdout)

    @staticmethod
    def render(side, missing=None):
        directory = MISP / f"misp-{side}"
        compose = directory / "docker-compose.yml"
        template = (directory / "template.env").read_text(encoding="utf-8")
        values = {name: secrets.token_urlsafe(24) for name in REQUIRED}
        for name, value in values.items():
            template = template.replace(f"{name}=\n", f"{name}={'' if name == missing else value}\n", 1)
        env = os.environ.copy()
        # The caller's actual MISP settings and secrets must not enter the test.
        for name in re.findall(r"\$\{([A-Z][A-Z0-9_]*)", compose.read_text(encoding="utf-8")):
            env.pop(name, None)
        with tempfile.TemporaryDirectory(prefix="ztc-misp-config-") as temporary:
            env_file = Path(temporary) / ".env"
            env_file.write_text(template, encoding="utf-8")
            command = ["docker", "compose", "--project-name", f"misp-{side}", "--profile", "misp-guard", "--env-file", str(env_file),
                       "-f", str(compose), "config"]
            command += ["--quiet"] if missing else ["--format", "json"]
            result = subprocess.run(command, env=env, capture_output=True, text=True, encoding="utf-8", check=False)
        return result, values

    def test_images_match_immutable_lock_and_need_no_local_build_context(self):
        images = json.loads((MISP / "images.lock.json").read_text(encoding="utf-8"))["images"]
        for config in self.configs.values():
            for name, component in COMPONENTS.items():
                service = config["services"][name]
                self.assertEqual(service["image"], images[component]["image"])
                self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$")
                self.assertNotIn("build", service)

    def test_only_loopback_interfaces_are_published_by_default(self):
        for config in self.configs.values():
            for service in config["services"].values():
                for port in service.get("ports", []):
                    self.assertEqual(port["host_ip"], "127.0.0.1")
            self.assertNotIn("ports", config["services"]["db"])
            self.assertNotIn("ports", config["services"]["redis"])

    def test_stacks_have_distinct_ports_networks_and_persistent_database_volumes(self):
        a, b = self.configs["a"], self.configs["b"]
        ports = lambda c: {p["published"] for s in c["services"].values() for p in s.get("ports", [])}
        self.assertFalse(ports(a) & ports(b))
        self.assertNotEqual(a["volumes"]["mysql_data"]["name"], b["volumes"]["mysql_data"]["name"])
        self.assertNotEqual(a["networks"]["default"]["name"], b["networks"]["default"]["name"])
        for config in (a, b):
            db_mount = next(m for m in config["services"]["db"]["volumes"] if m["target"] == "/var/lib/mysql")
            self.assertEqual((db_mount["type"], db_mount["source"]), ("volume", "mysql_data"))
        core_a, core_b = (c["services"]["misp-core"] for c in (a, b))
        self.assertNotEqual(core_a["environment"]["ADMIN_ORG_UUID"], core_b["environment"]["ADMIN_ORG_UUID"])
        paths = lambda c: {m["source"] for m in c["volumes"] if m["type"] == "bind"}
        self.assertFalse(paths(core_a) & paths(core_b))

    def test_missing_required_secret_fails_without_printing_other_secret_values(self):
        for side in ("a", "b"):
            for missing in REQUIRED:
                with self.subTest(instance=side, missing=missing):
                    result, values = self.render(side, missing=missing)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(missing, result.stderr)
                    for secret in values.values():
                        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_startup_disables_plaintext_credential_logging(self):
        for config in self.configs.values():
            core = config["services"]["misp-core"]
            env = core["environment"]
            self.assertEqual(str(env["DISABLE_PRINTING_PLAINTEXT_CREDENTIALS"]).lower(), "true")
            self.assertRegex(core["healthcheck"]["start_period"], r"^30m(?:0s)?$")
