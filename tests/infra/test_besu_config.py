"""Tests hors-ligne de la configuration Besu (SCRUM-12). Aucun Docker requis.

Lancement : python -m unittest discover -s tests -t .
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BESU = ROOT / "infra" / "besu"


class BesuConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = json.loads((BESU / "config" / "qbft-config.json").read_text(encoding="utf-8"))
        cls.compose = (BESU / "docker-compose.yml").read_text(encoding="utf-8")

    def test_quatre_validateurs_qbft(self):
        self.assertEqual(self.cfg["blockchain"]["nodes"]["count"], 4)
        self.assertIn("qbft", self.cfg["genesis"]["config"])

    def test_gas_nul(self):
        self.assertTrue(self.cfg["genesis"]["config"].get("zeroBaseFee"))
        self.assertIn("--min-gas-price=0", self.compose)

    def test_chain_id_prive(self):
        self.assertNotIn(self.cfg["genesis"]["config"]["chainId"], (1, 5, 11155111, 17000))

    def test_rpc_publie_en_local_uniquement(self):
        ports = re.findall(r'-\s*"([^"]*):8545"', self.compose)
        self.assertEqual(len(ports), 4)
        for p in ports:
            self.assertTrue(p.startswith("127.0.0.1:"), p)
        self.assertNotIn("30303:30303", self.compose, "le P2P ne doit pas être publié sur l'hôte")

    def test_api_rpc_limitees(self):
        apis = re.search(r"--rpc-http-api=(\S+)", self.compose).group(1).split(",")
        for dangerous in ("ADMIN", "DEBUG", "PERM", "TXPOOL", "MINER", "PLUGINS"):
            self.assertNotIn(dangerous, apis)
        self.assertIn("--rpc-ws-enabled=false", self.compose)
        self.assertNotIn("host-allowlist=*", self.compose)

    def test_permissions_et_cles_en_lecture_seule(self):
        self.assertIn("--permissions-nodes-config-file-enabled=true", self.compose)
        self.assertEqual(len(re.findall(r"generated/nodes/node-[a-d]:/keys:ro", self.compose)), 4)

    def test_generated_ignore_par_git(self):
        self.assertIn("generated/", (BESU / ".gitignore").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
