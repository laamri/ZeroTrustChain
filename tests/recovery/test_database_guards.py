"""MISP restore must authenticate first and refuse production/active/nonempty storage."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import json

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import misp_recovery
from recovery import RecoveryError


class DatabaseGuards(unittest.TestCase):
    def test_production_project_refused_before_docker(self):
        db = misp_recovery.MispDatabase('misp-a', ['unused.yaml'], 'unused.env')
        with patch.object(db, 'call') as call:
            with self.assertRaises(RecoveryError): db.require_isolated_empty()
            call.assert_not_called()

    def test_active_application_refused(self):
        db = misp_recovery.MispDatabase('ztc-restore-a', ['unused.yaml'], 'unused.env')
        with patch.object(db, 'call', return_value=b'db\nmisp-core\n'):
            with self.assertRaises(RecoveryError): db.require_isolated_empty()

    def test_corrupt_archive_never_reaches_database(self):
        db = misp_recovery.MispDatabase('ztc-restore-a', ['unused.yaml'], 'unused.env')
        with tempfile.TemporaryDirectory(prefix='us047-db-guard-') as temporary:
            bad = Path(temporary) / 'bad.ztcb'
            bad.write_bytes(b'corrupted archive')
            with patch.object(db, 'call') as call:
                with self.assertRaises(Exception): db.restore(bad, bad, 'org-a')
                call.assert_not_called()

    def test_project_and_database_cannot_inject_shell_arguments(self):
        for project, database in (('--privileged', 'misp'), ('ztc-restore-a', 'misp; DROP DATABASE misp;')):
            with self.assertRaises(RecoveryError):
                misp_recovery.MispDatabase(project, ['unused.yaml'], 'unused.env', database)

    def test_bind_mounted_database_is_refused(self):
        db = misp_recovery.MispDatabase('ztc-restore-a', ['unused.yaml'], 'unused.env')
        answers = [b'db\n', b'a' * 64, json.dumps([{'Destination': '/var/lib/mysql', 'Type': 'bind'}]).encode()]
        with patch.object(db, 'call', side_effect=answers):
            with self.assertRaises(RecoveryError): db.require_isolated_empty()

    def test_volume_owned_by_another_project_is_refused(self):
        db = misp_recovery.MispDatabase('ztc-restore-a', ['unused.yaml'], 'unused.env')
        mounts = [{'Destination': '/var/lib/mysql', 'Type': 'volume', 'Name': 'ztc-restore-a_mysql_data'}]
        with patch.object(db, 'call', side_effect=[b'db\n', b'a' * 64, json.dumps(mounts).encode(), b'misp-a']):
            with self.assertRaises(RecoveryError): db.require_isolated_empty()


if __name__ == '__main__': unittest.main()
