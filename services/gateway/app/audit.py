"""US-059: local user attribution, with an explicit allowlist of stored metadata.

Request bodies, query strings, cookies and free text are never read by this module.
An intent is committed before a mutation is dispatched; interrupted intents remain
visible as started (unknown result). This journal is not an immutable ledger.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import cookie_parser
from ztc_auth import ProblemError
from ztc_auth.problems import STATUS, problem_response

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HASH = re.compile(r"^0x[0-9a-f]{64}$")
STATES = frozenset({"draft", "pending", "preparing", "prepared", "encrypted", "stored", "submitting",
                    "submitted", "confirming", "confirmed", "failed", "reverted", "verified", "imported",
                    "received", "fetching", "verifying", "rejected", "unavailable", "active", "suspended"})
OUTCOMES = ("started", "succeeded", "accepted", "denied", "failed")
log = logging.getLogger("ztc.gateway.audit")


def identifier(value, pattern=UUID):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def references(operation, path):
    """Only typed identifiers from contract parameters; never store the raw URL."""
    result = {}
    for template, value in zip(operation.path.split("/"), path.split("/")):
        if template == "{publication_id}":
            result["publication_id"] = identifier(value, HASH)
        elif template == "{version}" and value.isascii() and value.isdigit() and len(value) <= 10:
            result["version"] = int(value)
        elif template in ("{draft_id}", "{import_id}", "{user_id}", "{request_id}", "{event_uuid}"):
            if identifier(value):
                result.update(reference_type=template[1:-1], reference_id=value)
    return result


def response_metadata(body):
    try:
        data = json.loads(body)
    except (ValueError, UnicodeError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    result = {}
    for key, pattern in (("publication_id", HASH), ("operation_id", UUID)):
        if identifier(data.get(key), pattern):
            result[key] = data[key]
    if type(data.get("version")) is int and 1 <= data["version"] <= 2**32 - 1:
        result["version"] = data["version"]
    for key in ("draft_id", "import_id", "user_id", "request_id", "event_uuid"):
        if identifier(data.get(key)):
            result.update(reference_type=key, reference_id=data[key])
            break
    tx = data.get("tx")
    tx_hash = tx.get("tx_hash") if isinstance(tx, dict) else data.get("tx_hash")
    if identifier(tx_hash, HASH):
        result["tx_hash"] = tx_hash
    if isinstance(data.get("state"), str) and data["state"] in STATES:
        result["service_state"] = data["state"]
    if isinstance(data.get("code"), str) and data["code"] in STATUS:
        result["error_code"] = data["code"]
    return result


class AuditStore:
    def __init__(self, path: Path, *, retention_days=90, max_events=100_000):
        self.retention_days, self.max_events = retention_days, max_events
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA secure_delete = ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS audit (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                org_id TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL,
                action TEXT NOT NULL, correlation_id TEXT NOT NULL,
                outcome TEXT NOT NULL, http_status INTEGER, metadata TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_org ON audit(org_id, event_id);
            CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
        """)
        if os.name == "posix":
            path.chmod(0o600)
        with self.lock:
            self._purge(int(time.time()))

    def _purge(self, now):
        self.db.execute("DELETE FROM audit WHERE at < ?", (now - self.retention_days * 86400,))
        self.db.execute("DELETE FROM audit WHERE event_id <= COALESCE("
                        "(SELECT event_id FROM audit ORDER BY event_id DESC LIMIT 1 OFFSET ?), 0)",
                        (self.max_events,))

    def begin(self, principal, action, correlation_id, metadata):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute("INSERT INTO audit (at, org_id, user_id, role, action, correlation_id, "
                                      "outcome, metadata) VALUES (?, ?, ?, ?, ?, ?, 'started', ?)",
                                      (int(time.time()), principal.org_id, principal.user_id, principal.role,
                                       action, correlation_id, json.dumps(metadata)))
                self._purge(int(time.time()))
                self.db.execute("COMMIT")
                return cur.lastrowid
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def finish(self, event_id, status, metadata):
        outcome = "accepted" if status == 202 else ("succeeded" if status < 400 else (
            "denied" if status in (401, 403) else "failed"))
        with self.lock:
            row = self.db.execute("SELECT metadata FROM audit WHERE event_id = ?", (event_id,)).fetchone()
            if row:
                merged = {**json.loads(row["metadata"]), **metadata}
                self.db.execute("UPDATE audit SET outcome = ?, http_status = ?, metadata = ? WHERE event_id = ?",
                                (outcome, status, json.dumps(merged), event_id))

    def page(self, org_id, *, limit=50, before=None, action=None, outcome=None, user_id=None):
        clauses, args = ["org_id = ?"], [org_id]
        for name, value, operator in (("event_id", before, "<"), ("action", action, "="),
                                      ("outcome", outcome, "="), ("user_id", user_id, "=")):
            if value is not None:
                clauses.append(f"{name} {operator} ?")
                args.append(value)
        with self.lock:
            self._purge(int(time.time()))
            rows = self.db.execute("SELECT * FROM audit WHERE " + " AND ".join(clauses) +
                                   " ORDER BY event_id DESC LIMIT ?", (*args, limit + 1)).fetchall()
        items = [{**dict(row), "metadata": json.loads(row["metadata"])} for row in rows[:limit]]
        return {"items": items, "next_before": items[-1]["event_id"] if len(rows) > limit else None,
                "retention_days": self.retention_days, "max_events": self.max_events}


class AuditMiddleware:
    def __init__(self, app, *, store, sessions, matrix):
        self.app, self.store, self.sessions, self.matrix = app, store, sessions, matrix

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH", "DELETE"):
            return await self.app(scope, receive, send)
        operation = self.matrix.match(scope["method"], scope["path"], {"gateway", "cti", "sharing", "blockchain", "admin"})
        if operation is None or operation.anonymous or not operation.human_roles:
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        try:
            principal = self.sessions.authenticate(dict(headers), cookie_parser(headers.get("cookie", "")))
        except ProblemError:
            # No verified local identity: the existing authentication refusal still applies.
            return await self.app(scope, receive, send)
        correlation = str(uuid.uuid4())  # never trust a caller-supplied correlation/identity
        scope.setdefault("state", {})["audit_correlation_id"] = correlation
        try:
            event_id = self.store.begin(principal, operation.operation_id, correlation, references(operation, scope["path"]))
        except sqlite3.Error:
            log.error("audit intent unavailable correlation_id=%s", correlation)
            return await problem_response("INTERNAL", "Journal d'audit indisponible : action non transmise.",
                                          correlation_id=correlation)(scope, receive, send)
        status, body, overflow, finished = 500, bytearray(), False, False

        def finish():
            nonlocal finished
            if finished:
                return
            finished = True
            try:
                self.store.finish(event_id, status, response_metadata(body) if not overflow else {})
            except sqlite3.Error:
                # Preserve the durable intent, leave outcome unknown; do not replay a mutation.
                log.error("audit result unavailable correlation_id=%s", correlation)

        async def capture(message):
            nonlocal status, overflow
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)["X-Audit-Correlation-Id"] = correlation
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if len(body) + len(chunk) <= 65536 and not overflow:
                    body.extend(chunk)
                else:
                    body.clear()
                    overflow = True
                if not message.get("more_body", False):
                    finish()
            await send(message)

        try:
            await self.app(scope, receive, capture)
        except Exception:
            status = 500
            body.clear()
            finish()
            raise
