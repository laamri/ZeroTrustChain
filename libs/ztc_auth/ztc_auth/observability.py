"""US-046: bounded diagnostic traces. No request/response body, URL, token or identity is logged."""
from __future__ import annotations

from contextlib import contextmanager, closing, nullcontext
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
from inspect import signature
import json
import logging
import math
from pathlib import Path
import re
import sqlite3
import threading
import time
import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import Response

TRACE_HEADER = "X-Trace-Id"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
HEX = re.compile(r"^0x[0-9a-f]{64}$")
NAME = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,79}$")
KINDS = {"draft", "import", "operation", "publication", "transaction", "related_trace"}
STATES = {"draft", "prepared", "submitted", "confirmed", "available", "unavailable", "failed", "pending",
          "reverted", "discovered", "fetched", "verified", "imported", "rejected"}
CURRENT = ContextVar("ztc_trace_id", default=None)
log = logging.getLogger("ztc.operations")


def trace_headers():
    return {TRACE_HEADER: CURRENT.get()} if CURRENT.get() else {}


class Telemetry:
    MAX_EVENTS = 10000
    RETENTION_SECONDS = 14 * 86400

    def __init__(self, data_dir, service, organization):
        self.service, self.organization = service, organization
        self.path = Path(data_dir) / "operations.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.started, self.total, self.errors, self.inflight = time.monotonic(), 0, 0, 0
        self.duration_total, self.duration_max, self.degraded = 0., 0., False
        with self.db() as db:
            db.executescript("CREATE TABLE IF NOT EXISTS trace_tasks (kind TEXT, reference TEXT, trace_id TEXT, "
                             "at REAL, PRIMARY KEY(kind, reference)); "
                             "CREATE TABLE IF NOT EXISTS trace_events (id INTEGER PRIMARY KEY, at REAL, trace_id TEXT, "
                             "event TEXT, fields TEXT); CREATE INDEX IF NOT EXISTS trace_lookup ON trace_events(trace_id);")

    def db(self):
        return closing(sqlite3.connect(self.path, timeout=1))

    @staticmethod
    def reference(kind, reference):
        if not isinstance(kind, str):
            return False
        pattern = HEX if kind in {"publication", "transaction"} else UUID
        return kind in KINDS and isinstance(reference, str) and pattern.fullmatch(reference)

    def bind(self, kind, reference):
        trace = CURRENT.get() or str(uuid.uuid4())
        if not self.reference(kind, reference):
            return trace
        try:
            with self.lock, self.db() as db, db:
                now = time.time()
                db.execute("DELETE FROM trace_tasks WHERE at < ?", (now - self.RETENTION_SECONDS,))
                db.execute("INSERT OR IGNORE INTO trace_tasks VALUES (?, ?, ?, ?)", (kind, reference, trace, now))
                trace = db.execute("SELECT trace_id FROM trace_tasks WHERE kind=? AND reference=?", (kind, reference)).fetchone()[0]
                if not isinstance(trace, str) or not UUID.fullmatch(trace):
                    self.degraded, trace = True, CURRENT.get() or str(uuid.uuid4())
                db.execute("DELETE FROM trace_tasks WHERE rowid IN (SELECT rowid FROM trace_tasks "
                           "ORDER BY at DESC LIMIT -1 OFFSET ?)", (self.MAX_EVENTS,))
        except sqlite3.Error:
            self.degraded = True
        return trace

    @contextmanager
    def flow(self, kind, reference):
        parent = CURRENT.get()
        trace = self.bind(kind, reference)
        if parent and parent != trace:
            self.emit("task_linked", kind="related_trace", reference=trace)
        token = CURRENT.set(trace)
        try:
            if parent and parent != trace:
                self.emit("task_linked", kind="related_trace", reference=parent)
            self.emit("task_followed", kind=kind, reference=reference)
            yield
        finally:
            CURRENT.reset(token)

    def safe_fields(self, fields):
        safe = {}
        if self.reference(fields.get("kind"), fields.get("reference")):
            safe.update(kind=fields["kind"], reference=fields["reference"])
        if fields.get("state") in STATES:
            safe["state"] = fields["state"]
        if isinstance(fields.get("operation"), str) and NAME.fullmatch(fields["operation"]):
            safe["operation"] = fields["operation"]
        if type(fields.get("status")) is int and 100 <= fields["status"] <= 599:
            safe["status"] = fields["status"]
        if isinstance(fields.get("duration_ms"), (int, float)) and math.isfinite(fields["duration_ms"]):
            safe["duration_ms"] = round(max(0, fields["duration_ms"]), 2)
        return safe

    def emit(self, event, **fields):
        trace = CURRENT.get()
        if not trace or not UUID.fullmatch(trace) or not NAME.fullmatch(event):
            return
        safe = self.safe_fields(fields)
        now = time.time()
        payload = {"at": datetime.fromtimestamp(now, timezone.utc).isoformat(), "service": self.service,
                   "organization": self.organization, "trace_id": trace, "event": event, **safe}
        level = logging.ERROR if safe.get("status", 0) >= 500 or safe.get("state") in {"failed", "reverted", "rejected"} else (
            logging.WARNING if safe.get("status", 0) >= 400 else logging.INFO)
        log.log(level, json.dumps(payload, separators=(",", ":")))
        try:
            with self.lock, self.db() as db, db:
                db.execute("INSERT INTO trace_events (at,trace_id,event,fields) VALUES (?,?,?,?)",
                           (now, trace, event, json.dumps(safe)))
                db.execute("DELETE FROM trace_events WHERE at < ? OR id <= "
                           "(SELECT COALESCE(MAX(id),0)-? FROM trace_events)", (now - self.RETENTION_SECONDS, self.MAX_EVENTS))
        except sqlite3.Error:
            self.degraded = True

    def snapshot(self, trace_id=None):
        with self.lock:
            metrics = {"requests": self.total, "errors": self.errors, "inflight": self.inflight,
                       "mean_ms": round(self.duration_total / max(1, self.total), 2), "max_ms": round(self.duration_max, 2),
                       "uptime_seconds": round(time.monotonic() - self.started, 2)}
        try:
            with self.db() as db:
                where, args = ("WHERE at>=? AND trace_id=?", (time.time() - self.RETENTION_SECONDS, trace_id)) if trace_id else (
                    "WHERE at>=?", (time.time() - self.RETENTION_SECONDS,))
                rows = db.execute(f"SELECT at, trace_id, event, fields FROM trace_events {where} ORDER BY id DESC LIMIT 30", args).fetchall()
            events = []
            for at, trace, event, encoded in rows:
                fields = json.loads(encoded)
                if not UUID.fullmatch(trace) or not NAME.fullmatch(event) or not isinstance(fields, dict):
                    self.degraded = True
                    continue
                events.append({"at": at, "trace_id": trace, "event": event, **self.safe_fields(fields)})
        except (sqlite3.Error, ValueError, TypeError):
            self.degraded, events = True, []
        return {"metrics": metrics, "events": events, "diagnostics_degraded": self.degraded,
                "retention_days": 14, "max_events": self.MAX_EVENTS, "metrics_scope": "since_process_start"}


def trace_task(kind, position=0, attribute=None):
    """Follow a persisted task's original trace, including workers started after a restart."""
    def decorate(method):
        argument = tuple(signature(method).parameters)[position + 1]
        @wraps(method)
        def wrapped(self, *args, **kwargs):
            telemetry = getattr(self, "telemetry", None)
            value = args[position] if len(args) > position else kwargs.get(argument)
            reference = getattr(value, attribute, None) if attribute else value
            with telemetry.flow(kind, reference) if telemetry else nullcontext():
                started = time.monotonic()
                try:
                    result = method(self, *args, **kwargs)
                    if telemetry and getattr(result, "tx_hash", None):
                        telemetry.emit("transaction_observed", kind="transaction", reference=result.tx_hash, state=result.state)
                    return result
                finally:
                    if telemetry:
                        telemetry.emit("task_call", kind=kind, reference=reference, duration_ms=(time.monotonic() - started) * 1000)
        return wrapped
    return decorate


class TraceMiddleware:
    def __init__(self, app, *, telemetry, matrix, trust_header):
        self.app, self.telemetry, self.matrix, self.trust_header = app, telemetry, matrix, trust_header

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        supplied = Headers(scope=scope).get(TRACE_HEADER, "")
        trace = supplied if self.trust_header and UUID.fullmatch(supplied) else str(uuid.uuid4())
        token = CURRENT.set(trace)
        scope.setdefault("state", {})["trace_id"] = trace
        started, status = time.monotonic(), 500
        with self.telemetry.lock:
            self.telemetry.inflight += 1
        async def capture(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)[TRACE_HEADER] = trace
            await send(message)
        try:
            await self.app(scope, receive, capture)
        finally:
            elapsed = (time.monotonic() - started) * 1000
            with self.telemetry.lock:
                self.telemetry.total += 1
                self.telemetry.errors += int(status >= 400)
                self.telemetry.inflight -= 1
                self.telemetry.duration_total += elapsed
                self.telemetry.duration_max = max(self.telemetry.duration_max, elapsed)
            operation = self.matrix.match(scope["method"], scope["path"], {"gateway", "cti", "sharing", "blockchain", "admin"})
            self.telemetry.emit("http_completed", operation=operation.operation_id if operation else "unmatched",
                                status=status, duration_ms=elapsed)
            CURRENT.reset(token)


def install_observability(app, *, data_dir, service, organization, trust_header=True):
    # Transport/debug/access logs may contain full URLs, queries or bearer headers. Our request log uses
    # the operation ID from the versioned route matrix and never a caller-controlled URL/path.
    for name in ("httpx", "httpcore", "urllib3", "pymisp", "web3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").disabled = True
    if not log.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(handler)
        log.setLevel(logging.INFO)
        log.propagate = False
    telemetry = app.state.telemetry = Telemetry(data_dir, service, organization)
    app.add_middleware(TraceMiddleware, telemetry=telemetry, matrix=app.state.role_matrix, trust_header=trust_header)
    return telemetry


def state_counts(path, table):
    """Read aggregate task states only; table identifiers are selected by code, never by a request."""
    if table not in {"drafts", "receptions", "tx_tasks", "creations"}:
        raise ValueError("unknown task store")
    try:
        with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            if table == "creations":
                return dict(db.execute("SELECT CASE WHEN created_at IS NULL THEN 'pending' ELSE 'created' END, "
                                       "COUNT(*) FROM creations GROUP BY 1"))
            rows = db.execute(f"SELECT state,COUNT(*) FROM {table} GROUP BY state").fetchall()
            result = {}
            for state, count in rows:
                key = state if state in STATES else "unknown"
                result[key] = result.get(key, 0) + count
            return result
    except sqlite3.Error:
        return None


def register_operator(app, telemetry, *, prefix, probe):
    from fastapi import Depends
    from ztc_auth.fastapi_support import current_principal
    from ztc_auth.problems import ProblemError

    @app.get(prefix + "/operations/status")
    def status(response: Response, principal=Depends(current_principal)):
        response.headers["Cache-Control"] = "no-store"
        try:
            dependencies, tasks, index = probe()
        except Exception:
            dependencies, tasks, index = {"dependencies": "down"}, {}, None
        data = telemetry.snapshot()
        healthy = (all(value == "up" for value in dependencies.values()) and not data["diagnostics_degraded"]
                   and all(value is not None for value in tasks.values()) and not (index or {}).get("degraded", False))
        return {"service": telemetry.service, "organization": telemetry.organization, "process": "up",
                "status": "up" if healthy else "degraded", "dependencies": dependencies, "tasks": tasks,
                "index": index, **data}

    @app.get(prefix + "/operations/traces/{trace_id}")
    def trace(trace_id: str, response: Response, principal=Depends(current_principal)):
        if not UUID.fullmatch(trace_id):
            raise ProblemError("VALIDATION_FAILED", "Identifiant de trace : UUID v4 attendu.")
        response.headers["Cache-Control"] = "no-store"
        return telemetry.snapshot(trace_id)
