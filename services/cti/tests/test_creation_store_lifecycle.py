"""Every creation-store operation releases its SQLite handle without relying on GC."""
import sqlite3
from unittest.mock import patch
import pytest
from app.creation_store import CreationStore


def test_all_connections_are_closed_while_references_are_retained(tmp_path):
    connections=[]
    connect=sqlite3.connect
    def tracked(*args,**kwargs):
        db=connect(*args,**kwargs);connections.append(db);return db
    with patch('app.creation_store.sqlite3.connect',side_effect=tracked):
        store=CreationStore(tmp_path)
        store.reserve('operation','synthetic-event','fingerprint','synthetic-user')
        store.mark_created('operation')
        assert store.get('operation').created
    for db in connections:
        with pytest.raises(sqlite3.ProgrammingError): db.execute('SELECT 1')
    store.path.unlink()
