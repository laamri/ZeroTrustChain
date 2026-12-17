"""US-047: real encrypted archives, filesystem boundaries, SQLite and corruption refusal."""
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('recovery', ROOT / 'tools/recovery.py')
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='us047-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / 'backup.key'
        recovery.generate_key(self.key)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'secret.pem').write_bytes(b'PRIVATE-SYNTHETIC-CANARY')
        (self.source / 'nested').mkdir()
        (self.source / 'nested/packet.cti1').write_bytes(os.urandom(4096))
        self.archive = self.root / 'org-a.ztcb'

    def backup(self):
        return recovery.backup({'sharing': self.source}, self.archive, self.key, 'org-a', quiesced=True)

    def test_encrypted_roundtrip_and_private_restoration(self):
        summary = self.backup()
        self.assertNotIn(b'PRIVATE-SYNTHETIC-CANARY', self.archive.read_bytes())
        self.assertNotIn(b'secret.pem', self.archive.read_bytes())
        self.assertEqual(recovery.verify(self.archive, self.key, 'org-a'), summary)
        target = self.root / 'fresh'
        recovery.verify(self.archive, self.key, 'org-a', target)
        for path in self.source.rglob('*'):
            if path.is_file():
                restored = target / 'sharing' / path.relative_to(self.source)
                self.assertEqual(restored.read_bytes(), path.read_bytes())
                if os.name != 'nt': self.assertEqual(restored.stat().st_mode & 0o777, 0o600)

    def test_nonce_changes_with_same_key(self):
        self.backup()
        other = self.root / 'second.ztcb'
        recovery.backup({'sharing': self.source}, other, self.key, 'org-a', quiesced=True)
        self.assertNotEqual(self.archive.read_bytes(), other.read_bytes())

    def test_wrong_key_org_and_corruption_never_create_destination(self):
        self.backup()
        wrong = self.root / 'wrong.key'
        recovery.generate_key(wrong)
        original = self.archive.read_bytes()
        variants = [original[:-1], original[:40] + bytes([original[40] ^ 1]) + original[41:],
                    original[:-16] + bytes(16)]
        for i, data in enumerate(variants):
            damaged = self.root / f'corrupt-{i}.ztcb'
            damaged.write_bytes(data)
            target = self.root / f'bad-{i}'
            with self.assertRaises(Exception): recovery.verify(damaged, self.key, 'org-a', target)
            self.assertFalse(target.exists())
        for key, org in ((wrong, 'org-a'), (self.key, 'org-b')):
            with self.assertRaises(Exception): recovery.verify(self.archive, key, org, self.root / 'bad')
            self.assertFalse((self.root / 'bad').exists())

    def test_never_overwrites_archive_key_or_destination(self):
        self.backup()
        content = self.archive.read_bytes()
        with self.assertRaises(recovery.RecoveryError): self.backup()
        self.assertEqual(self.archive.read_bytes(), content)
        with self.assertRaises(FileExistsError): recovery.generate_key(self.key)
        target = self.root / 'existing'
        target.mkdir()
        (target / 'sentinel').write_text('keep')
        with self.assertRaises(recovery.RecoveryError): recovery.verify(self.archive, self.key, 'org-a', target)
        self.assertEqual((target / 'sentinel').read_text(), 'keep')

    def test_quiescence_key_separation_and_validator_guard(self):
        with self.assertRaises(recovery.RecoveryError):
            recovery.backup({'sharing': self.source}, self.archive, self.key, 'org-a')
        (self.source / 'validator_private.hex').write_text('not-a-real-key')
        with self.assertRaises(recovery.RecoveryError): self.backup()
        self.assertFalse(self.archive.exists())
        with self.assertRaises(recovery.RecoveryError):
            recovery.backup({'key': self.key}, self.archive, self.key, 'org-a', quiesced=True)

    def test_output_cannot_be_inside_source(self):
        with self.assertRaises(recovery.RecoveryError):
            recovery.backup({'sharing': self.source}, self.source / 'self.ztcb', self.key, 'org-a', quiesced=True)

    def test_source_changed_late_is_not_published(self):
        original_read = recovery.HashReader.read
        changed = False
        def read(reader, size=-1):
            nonlocal changed
            if not changed and str(reader.stream.name).endswith('packet.cti1'):
                (self.source / 'secret.pem').write_bytes(b'changed by a writer')
                changed = True
            return original_read(reader, size)
        with patch.object(recovery.HashReader, 'read', read):
            with self.assertRaises(recovery.RecoveryError): self.backup()
        self.assertFalse(self.archive.exists())

    def test_physical_validator_path_is_not_hidden_by_a_component_label(self):
        nodes = self.root / 'nodes' / 'node-a'
        nodes.mkdir(parents=True)
        (nodes / 'key').write_bytes(os.urandom(32))
        with self.assertRaises(recovery.RecoveryError):
            recovery.backup({'data': nodes}, self.archive, self.key, 'org-a', quiesced=True)

    @unittest.skipIf(os.name == 'nt', 'POSIX permission check')
    def test_world_readable_backup_key_is_refused(self):
        self.key.chmod(0o644)
        with self.assertRaises(recovery.RecoveryError): self.backup()

    def test_sqlite_wal_is_consolidated(self):
        db = sqlite3.connect(self.source / 'receptions.sqlite3')
        try:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE tasks(id INTEGER PRIMARY KEY, state TEXT)')
            db.execute("INSERT INTO tasks VALUES(1,'imported')")
            db.commit()
            self.backup()
            target = self.root / 'fresh'
            recovery.verify(self.archive, self.key, 'org-a', target)
            with sqlite3.connect(target / 'sharing/receptions.sqlite3') as restored:
                self.assertEqual(restored.execute('SELECT state FROM tasks').fetchone()[0], 'imported')
            restored.close()
            self.assertFalse((target / 'sharing/receptions.sqlite3-wal').exists())
        finally:
            db.close()

    def test_quiesced_wal_database_source_is_not_modified_by_snapshot(self):
        path = self.source / 'publications.sqlite3'
        with sqlite3.connect(path) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE publications(id INTEGER PRIMARY KEY)')
            db.execute('INSERT INTO publications VALUES(1)')
        db.close()
        names = sorted(p.name for p in self.source.iterdir())
        modified = self.source.stat().st_mtime_ns
        self.backup()
        self.assertEqual(names, sorted(p.name for p in self.source.iterdir()))
        self.assertEqual(modified, self.source.stat().st_mtime_ns)

    def test_links_are_not_followed(self):
        link = self.source / 'link'
        try: link.symlink_to(self.key)
        except (OSError, NotImplementedError): self.skipTest('Symlinks not permitted on this host')
        with self.assertRaises(recovery.RecoveryError): self.backup()

    def test_authenticated_malicious_tar_is_still_refused(self):
        for name, kind in (('../escape', tarfile.REGTYPE), ('payload/link', tarfile.SYMTYPE),
                           ('payload/C:evil', tarfile.REGTYPE), ('payload/CON', tarfile.REGTYPE)):
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode='w:gz') as tar:
                item = tarfile.TarInfo(name)
                item.type = kind
                item.linkname = '../escape'
                tar.addfile(item, io.BytesIO())
            nonce = os.urandom(12)
            header = recovery.MAGIC + b'\x05org-a' + nonce
            encryptor = Cipher(algorithms.AES(self.key.read_bytes()), modes.GCM(nonce)).encryptor()
            encryptor.authenticate_additional_data(header)
            ciphertext = encryptor.update(raw.getvalue()) + encryptor.finalize()
            self.archive.write_bytes(header + ciphertext + encryptor.tag)
            with self.assertRaises(Exception): recovery.verify(self.archive, self.key, 'org-a', self.root / 'bad')
            self.assertFalse((self.root / 'bad').exists())

    def test_cli_errors_do_not_echo_secret_paths_or_key_material(self):
        command = [sys.executable, str(ROOT / 'tools/recovery.py'), 'verify', '--archive', str(self.archive),
                   '--key-file', str(self.key), '--org', 'org-a']
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__': unittest.main()
