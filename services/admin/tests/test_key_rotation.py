"""US-036: authenticated rotation preserves immutable old reads and replay responses."""
from datetime import timedelta
import tempfile
import unittest
import uuid
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from support import Lab, A, B, ROOT
from app.directory.domain import public_rsa
from app.directory.store import DirectoryStore


class KeyRotationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lab = Lab(self.tmp.name)
        self.client = self.lab.client()
        self.addCleanup(self.client.close)
        self.initial = self.lab.publish(self.client).json()
        self.lab.now += timedelta(seconds=2)

    def rotation(self, previous=None):
        pem = (ROOT/'Docs/contracts/v1/crypto/vectors/test-keys/org-A-enc-rsa3072.pub.pem').read_text()
        return dict(self.lab.fixture, operation_id=str(uuid.uuid4()), kid='encryption-v2',
                    previous_kid=previous or self.initial['kid'], public_key_pem=pem,
                    fingerprint_sha256=public_rsa(pem)[1])

    def test_rotation_current_selection_old_read_and_replays_survive_restart(self):
        command=self.rotation()
        result=self.lab.publish(self.client,command)
        self.assertEqual(result.status_code,201,result.text)
        self.assertEqual(self.lab.app.state.directory.store.current(B)['kid'],'encryption-v2')
        self.assertEqual(self.lab.read(self.client).json(),self.initial)
        self.assertEqual(self.lab.publish(self.client).json(),self.initial)
        self.assertEqual(self.lab.publish(self.client,command).json(),result.json())
        with self.lab.client(self.lab.application()) as restarted:
            self.assertEqual(self.lab.read(restarted).json(),self.initial)
            self.assertEqual(self.lab.read(restarted,kid='encryption-v2').json(),result.json())

    def test_foreign_reader_stale_previous_and_invalid_key_leave_current_unchanged(self):
        for command, kwargs in [(self.rotation(),{'caller':A}), (self.rotation(),{'role':'reader'}),
                                (self.rotation('stale-kid'),{}),
                                (dict(self.rotation(),public_key_pem='invalid'),{})]:
            response=self.lab.publish(self.client,command,**kwargs)
            self.assertIn(response.status_code,(403,409,422),response.text)
            self.assertEqual(self.lab.read(self.client).json(),self.initial)

    def test_same_key_relabel_and_reused_kid_are_refused(self):
        for command in [dict(self.rotation(), public_key_pem=self.lab.fixture['public_key_pem'],
                             fingerprint_sha256=self.lab.fixture['fingerprint_sha256']),
                        dict(self.rotation(), kid=self.initial['kid'])]:
            response=self.lab.publish(self.client,command)
            self.assertEqual(response.status_code,409,response.text)

    def test_legacy_database_backfill_preserves_original_idempotent_response(self):
        path=Path(self.tmp.name)/'legacy.sqlite3'
        with closing(sqlite3.connect(path)) as db:
            db.execute('CREATE TABLE directory_keys (org_id TEXT PRIMARY KEY,kid TEXT NOT NULL,entry_json TEXT NOT NULL, UNIQUE(org_id,kid))')
            db.execute('CREATE TABLE directory_operations (caller TEXT,method TEXT,target TEXT,operation_id TEXT,body_hash TEXT,org_id TEXT,PRIMARY KEY(caller,method,target,operation_id))')
            db.execute('INSERT INTO directory_keys VALUES(?,?,?)',(B,self.initial['kid'],json.dumps(self.initial)))
            db.execute('INSERT INTO directory_operations VALUES(?,?,?,?,?,?)',(B,'POST','/keys','old-op','old-hash',B))
            db.commit()
        store=DirectoryStore(path)
        self.assertEqual(store.current(B),self.initial)
        entry,replay=store.declare(B,'/keys','old-op','old-hash',lambda: self.fail('Replay must not build a new entry'))
        self.assertTrue(replay)
        self.assertEqual(entry,self.initial)


if __name__=='__main__': unittest.main()
