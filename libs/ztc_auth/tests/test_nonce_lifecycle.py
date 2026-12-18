"""SCRUM-77: initialization releases the SQLite handle without requiring GC."""
import sqlite3
from unittest.mock import patch

from ztc_auth.exchange import NonceStore
from ztc_auth.problems import ProblemError
import pytest


def test_initialization_closes_connection_and_replay_persists(tmp_path):
    path = tmp_path / 'nonces.sqlite3'
    connections = []
    connect = sqlite3.connect
    def tracked(*args, **kwargs):
        connection = connect(*args, **kwargs)
        connections.append(connection)
        return connection
    with patch('ztc_auth.exchange.sqlite3.connect', side_effect=tracked):
        store = NonceStore(path)
        # Keep a strong reference: garbage collection cannot hide a missing close.
        with pytest.raises(sqlite3.ProgrammingError):
            connections[0].execute('SELECT 1')
        store.reserve('org-test', 'nonce-test', 10)
        reopened = NonceStore(path)
        with pytest.raises(ProblemError) as error:
            reopened.reserve('org-test', 'nonce-test', 11)
        assert error.value.code == 'REPLAY_DETECTED'
        for connection in connections:
            with pytest.raises(sqlite3.ProgrammingError):
                connection.execute('SELECT 1')
    path.unlink()
