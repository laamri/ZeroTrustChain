"""US-050: bounded, fail-closed packet cleanup. Simulation is the default and never writes.

Run inside the sharing instance as its existing OS user:
    python -m app.maintenance [--apply] [--older-than-hours 24] [--limit 20] [--scan-limit 1000]
No API endpoint, key provisioning, application startup or database migration is performed.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from ztc_auth import CallerTokenIssuer, ProblemError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import load_settings
from app.exchange import ChainReader, UnconfiguredChain
from app.publications import HttpLedger, UnconfiguredLedger
from app.storage import BYTES32, VERSION_DIR, PacketStore, StorageError

TEMP_NAME = re.compile(r"^(?:del-)?[0-9a-f]{32}$")


def linked(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


class Maintenance:
    def __init__(self, store, chain, ledger):
        self.store, self.chain, self.ledger = store, chain, ledger

    def _files(self, path):
        if linked(path) or not path.resolve().is_relative_to(self.store.root) or not path.is_dir():
            raise ValueError("unsafe_entry")
        files = []
        for entry in path.iterdir():
            if len(files) >= 64 or linked(entry) or not entry.is_file():
                raise ValueError("unsafe_entry")
            files.append(entry)
        return files

    def _entries(self, report, scan_limit):
        scanned = 0
        def scan(path):
            try:
                with os.scandir(path) as entries:
                    yield from entries
            except OSError:
                report["diagnostics"].append({"reason": "scan_unavailable"})
        # Count directory entries, including unknown/empty publication folders, to bound the scan.
        for base in (self.store.tmp, self.store.packets):
            for entry in scan(base):
                scanned += 1
                if scanned > scan_limit:
                    report["scan_truncated"] = True
                    return
                path = Path(entry.path)
                if linked(path) or not entry.is_dir(follow_symlinks=False):
                    report["diagnostics"].append({"reason": "unsafe_entry"})
                    continue
                if base == self.store.tmp:
                    if TEMP_NAME.fullmatch(entry.name):
                        yield "temporary", path
                    else:
                        report["diagnostics"].append({"reason": "unrecognized_entry"})
                    continue
                if not BYTES32.fullmatch(entry.name):
                    report["diagnostics"].append({"reason": "unrecognized_entry"})
                    continue
                for version in scan(path):
                    scanned += 1
                    if scanned > scan_limit:
                        report["scan_truncated"] = True
                        return
                    if VERSION_DIR.fullmatch(version.name) and int(version.name) <= 65535:
                        yield "preparation", Path(version.path)
                    else:
                        report["diagnostics"].append({"reason": "unrecognized_entry"})

    def _reconcile(self, db, publication_id, version):
        row = db.execute("SELECT state, document, ledger_operation_id, lease_owner, next_attempt_at "
                         "FROM drafts WHERE publication_id = ? AND version = ?", (publication_id, version)).fetchone()
        if row is None:
            return "task_unknown"  # Cannot prove absence of an in-flight submission from a lost DB record.
        state, encoded, operation, owner, retry = row
        document = json.loads(encoded)
        if document.get("publication_id") != publication_id or document.get("version") != version:
            return "task_inconsistent"
        if owner is not None:
            return "task_leased"
        if (state != "failed" or document.get("state") != "failed" or retry is not None
                or (document.get("failure") or {}).get("retryable") is not False):
            return "task_active"
        if operation:
            task = self.ledger.get(operation)
            if not isinstance(task, dict) or task.get("operation_id") != operation or task.get("state") != "reverted":
                return "transaction_uncertain"
        elif document.get("tx") or (document.get("failure") or {}).get("at_state") not in ("draft", "prepared"):
            return "transaction_uncertain"
        try:
            self.chain.proof(publication_id, version)
        except ProblemError as exc:
            if exc.code == "NOT_FOUND":
                return None
            return "registry_unavailable"
        return "proof_present"  # Active, withdrawn, different hash or malformed proof: preserve all.

    def run(self, *, apply=False, older_than_s=86400, limit=20, scan_limit=1000, now=None):
        if not 1 <= limit <= 100 or not 1 <= scan_limit <= 10000 or older_than_s < 3600:
            raise ValueError("invalid_policy")
        now = time.time() if now is None else now
        report = {"mode": "apply" if apply else "simulation", "candidates": [], "removed": [],
                  "diagnostics": [], "scan_truncated": False, "checked_preparations": 0}
        for kind, path in self._entries(report, scan_limit):
            if len(report["candidates"]) >= limit:
                report["scan_truncated"] = True
                break
            reference = path.relative_to(self.store.root).as_posix()
            try:
                with self.store._lock:
                    files = self._files(path)
                    stamp = max([path.stat().st_mtime] + [f.stat().st_mtime for f in files])
                    if kind == "preparation":
                        pub, version = path.parent.name, int(path.name)
                        stored = self.store.get(pub, version)
                        if stored.state == "confirmed":
                            continue
                        created = datetime.fromisoformat(stored.stored_at.replace("Z", "+00:00"))
                        if created.tzinfo is None:
                            raise ValueError("invalid_timestamp")
                        stamp = max(stamp, created.timestamp())
                    if now - stamp < older_than_s:
                        continue
                    if kind == "preparation":
                        if report["checked_preparations"] >= limit:
                            report["scan_truncated"] = True
                            break
                        report["checked_preparations"] += 1
                        database = self.store.root / "drafts.sqlite3"
                        if linked(database):
                            raise ValueError("unsafe_database")
                        # No constructor/migration; RO simulation opens an existing DB and writes nothing.
                        with closing(sqlite3.connect(database.as_uri() + ("?mode=rw" if apply else "?mode=ro"),
                                                     uri=True, timeout=1, isolation_level=None)) as db:
                            db.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
                            try:
                                reason = self._reconcile(db, pub, version)
                                if reason:
                                    report["diagnostics"].append({"reference": reference, "reason": reason})
                                    continue
                                # The DB transaction excludes a new task/lease during the deletion decision.
                                self._eligible(report, kind, path, files, apply)
                            finally:
                                db.rollback()
                    else:
                        self._eligible(report, kind, path, files, apply)
            except Exception as exc:
                # Diagnostic allowlist: never expose exception text, keys, paths or CTI metadata.
                reason = str(exc) if isinstance(exc, ValueError) and str(exc) in {
                    "unsafe_entry", "unsafe_database"} else "reconciliation_uncertain"
                report["diagnostics"].append({"reference": reference, "reason": reason})
        return report

    def _eligible(self, report, kind, path, files, apply):
        item = {"reference": path.relative_to(self.store.root).as_posix(), "kind": kind,
                "bytes": sum(f.stat().st_size for f in files)}
        report["candidates"].append(item)
        if apply:
            # Validate absolute targets before moving/deleting. No recursive delete or traversal.
            self._files(path)
            if kind == "preparation":
                trash = self.store.tmp / ("del-" + uuid.uuid4().hex)
                if not trash.resolve().is_relative_to(self.store.tmp):
                    raise ValueError("unsafe_entry")
                os.rename(path, trash)
                path = trash
            for file in self._files(path):
                file.unlink()
            path.rmdir()
            report["removed"].append(item)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--older-than-hours", type=int, default=24)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--scan-limit", type=int, default=1000)
    args = parser.parse_args(argv)
    try:
        settings = load_settings()
        store = PacketStore(settings.data_dir, existing=True)
        chain, ledger = UnconfiguredChain(), UnconfiguredLedger()
        url = os.environ.get("CHAIN_URL", "").strip()
        key_path = store.root / "caller-sharing.key"
        # Read the existing raw Ed25519 key only; never invoke the provisioning helper in simulation.
        if url and key_path.is_file() and not linked(key_path):
            key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
            issuer = CallerTokenIssuer(key, org_slug=settings.org_slug, caller="sharing")
            chain, ledger = ChainReader(url, issuer), HttpLedger(url, issuer)
        report = Maintenance(store, chain, ledger).run(apply=args.apply, older_than_s=args.older_than_hours * 3600,
                                                      limit=args.limit, scan_limit=args.scan_limit)
        print(json.dumps(report, sort_keys=True))
        return 2 if report["diagnostics"] else 0
    except Exception:
        print(json.dumps({"error": "maintenance_unavailable", "mode": "apply" if args.apply else "simulation"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
