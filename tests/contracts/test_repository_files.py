"""The secret scan covers tracked and new sources, including force-added files."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.contracts.repository_files import source_files


class RepositoryFilesTest(unittest.TestCase):
    def test_git_sources_include_new_files_and_force_added_ignored_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            (root / ".gitignore").write_text("node_modules/\n.env\n", encoding="utf-8")
            (root / "tracked.py").write_text("# tracked\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked.py"], check=True)
            (root / "new.py").write_text("# not committed yet\n", encoding="utf-8")
            (root / ".env").write_text("LOCAL_ONLY=value\n", encoding="utf-8")
            modules = root / "node_modules"
            modules.mkdir()
            (modules / "dependency.pem").write_text("test dependency\n", encoding="utf-8")
            (modules / "force-added.pem").write_text("must still be scanned\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-f", "node_modules/force-added.pem"], check=True)
            actual = {p.relative_to(root).as_posix() for p in source_files(root)}
            self.assertEqual(actual, {".gitignore", "tracked.py", "new.py", "node_modules/force-added.pem"})

    def test_source_archive_prunes_dependencies_but_keeps_source_and_test_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ["node_modules/dependency.pem", ".venv/lib/key.pem", "src/main.py",
                         "tests/TEST-ONLY-key.pem", "tools/secrets/cli.py", "tests/secrets/test_secrets.py"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("test\n", encoding="utf-8")
            actual = {p.relative_to(root).as_posix() for p in source_files(root)}
            self.assertEqual(actual, {"src/main.py", "tests/TEST-ONLY-key.pem",
                                      "tools/secrets/cli.py", "tests/secrets/test_secrets.py"})
