"""US-047: encrypted, authenticated organisation backups; never starts services or validators.

Writers must be stopped by the operator. SQLite files are consolidated with the backup API.
Restore authenticates, checks every member and only then publishes a NEW destination.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, closing
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"ZTC-BACKUP-1\0"
BLOCK = 1024 * 1024
MAX_BYTES = 16 * 1024**3
MAX_FILES = 100_000
LABEL = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
ORG = re.compile(r"^org-[a-z0-9]+(?:-[a-z0-9]+)*$")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class RecoveryError(ValueError):
    pass


def protect(path: Path, directory=False):
    if os.name == "nt":
        identity = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip()
        rights = "(OI)(CI)F" if directory else "F"
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{identity}:{rights}", f"SYSTEM:{rights}"],
                       capture_output=True, check=True)
    else:
        path.chmod(0o700 if directory else 0o600)


@contextmanager
def private_temp(parent=None):
    with tempfile.TemporaryDirectory(prefix="ztc-recovery-", dir=parent) as temporary:
        path = Path(temporary)
        protect(path, directory=True)
        yield path


def generate_key(output: Path):
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        protect(output)
        stream.write(secrets.token_bytes(32))


def read_key(path: Path):
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise RecoveryError("Backup key permissions must be private")
    key = path.read_bytes()
    if len(key) != 32:
        raise RecoveryError("A separate 32-byte backup key is required")
    return key


def safe_name(name: str):
    parts = PurePosixPath(name).parts
    if (not parts or PurePosixPath(name).is_absolute() or "\\" in name or ":" in name
            or any(c in name for c in "\0\r\n") or any(ord(c) < 32 for c in name)
            or any(p in (".", "..") or p.endswith((".", " ")) or p.split(".")[0].upper() in RESERVED for p in parts)
            or str(PurePosixPath(name)) != name):
        raise RecoveryError("Unsafe or nonportable archive member")
    reject_validator(parts)
    return name


def reject_validator(parts):
    if (any(p.lower() in {"besu", "validators", "validator", "nodes"} or re.fullmatch(r"node-[a-z0-9]+", p.lower()) for p in parts)
            or any("validator_private" in p.lower() or p.lower() == "nodekey" for p in parts)):
        raise RecoveryError("Validator identities are excluded from organisation recovery")


def regular(path: Path):
    info = path.lstat()
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)() or getattr(info, "st_reparse_tag", 0):
        raise RecoveryError("Links and reparse points are not backed up")
    if not stat.S_ISREG(info.st_mode) and not stat.S_ISDIR(info.st_mode):
        raise RecoveryError("Only regular files and directories are accepted")
    return info


def sqlite_file(path):
    with path.open("rb") as stream:
        return stream.read(16) == b"SQLite format 3\0"


def inventory(sources, output):
    entries, names = [], set()
    for label, source in sources.items():
        if not LABEL.fullmatch(label):
            raise RecoveryError("Invalid component label")
        regular(source)
        source = source.resolve()
        reject_validator(source.parts)
        if output == source or source in output.parents:
            raise RecoveryError("Backup output must be outside every source")
        candidates = [(source, label)]
        if source.is_dir():
            for directory, dirs, files in os.walk(source, followlinks=False):
                for child in sorted(dirs + files):
                    path = Path(directory) / child
                    regular(path)  # reject junctions before os.walk descends into them
                    candidates.append((path, label + "/" + path.relative_to(source).as_posix()))
        for path, name in candidates:
            info = regular(path)
            safe_name(name)
            if info.st_size > MAX_BYTES:
                raise RecoveryError("Source exceeds the supported backup limit")
            if path.is_file() and path.name.endswith(("-wal", "-shm", "-journal")):
                base = path.with_name(path.name.rsplit("-", 1)[0])
                if base.is_file() and sqlite_file(base):
                    continue  # consolidated through sqlite3.Connection.backup, not copied independently
            if name.casefold() in names:
                raise RecoveryError("Case-insensitive path collision")
            names.add(name.casefold())
            entries.append((path, name, info))
            if len(entries) > MAX_FILES:
                raise RecoveryError("Too many archive members")
    if not entries:
        raise RecoveryError("At least one source component is required")
    return entries


class EncryptWriter:
    def __init__(self, stream, encryptor):
        self.stream, self.encryptor = stream, encryptor

    def write(self, data):
        self.stream.write(self.encryptor.update(data))
        return len(data)


class HashReader:
    def __init__(self, stream):
        self.stream, self.hash = stream, hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.hash.update(data)
        return data


def snapshot_sqlite(source, target):
    deadline = time.monotonic() + 30
    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise RecoveryError("SQLite snapshot timed out; stop writers first")
    # Opening a WAL database can create its shared-memory files even in mode=ro.
    # Consolidate a private copy so inspecting the backup never mutates the source.
    with private_temp(target.parent) as stage:
        selected = stage / "source.sqlite3"
        for suffix in ("", "-wal", "-journal"):
            path = Path(str(source) + suffix)
            if not path.exists():
                continue
            before = regular(path)
            if not stat.S_ISREG(before.st_mode):
                raise RecoveryError("Invalid SQLite companion file")
            cloned = Path(str(selected) + suffix)
            shutil.copyfile(path, cloned)
            protect(cloned)
            after = regular(path)
            if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                raise RecoveryError("SQLite source changed; stop writers first")
        with closing(sqlite3.connect(selected)) as original:
            with closing(sqlite3.connect(target)) as copy:
                original.backup(copy, pages=256, progress=progress, sleep=0.05)
    protect(target)


def backup(sources: dict[str, Path], output: Path, key_file: Path, org: str, *, quiesced=False):
    if not quiesced or not ORG.fullmatch(org) or not 5 <= len(org) <= 64:
        raise RecoveryError("Stop all writers and explicitly acknowledge a quiesced organisation snapshot")
    output = output.absolute()
    if os.path.lexists(output):
        raise RecoveryError("An archive is never overwritten")
    entries = inventory(sources, output.resolve())
    key = read_key(key_file)
    # Including the backup key would destroy the separation between archive and key custody.
    for source, _, _ in entries:
        if source.samefile(key_file) or (source.is_file() and source.stat().st_size == 32 and source.read_bytes() == key):
            raise RecoveryError("The backup key must remain separate from the archive")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = dict(format=1, org=org, created_at=datetime.now(timezone.utc).isoformat(), files=[])
    with private_temp(output.parent) as scratch:
        encrypted = scratch / "archive.partial"
        header = MAGIC + bytes([len(org)]) + org.encode("ascii") + secrets.token_bytes(12)
        cipher = Cipher(algorithms.AES(key), modes.GCM(header[-12:])).encryptor()
        cipher.authenticate_additional_data(header)
        total = 0
        with encrypted.open("xb") as stream:
            protect(encrypted)
            stream.write(header)
            with tarfile.open(mode="w|gz", fileobj=EncryptWriter(stream, cipher)) as tar:
                for source, name, original in entries:
                    info = tarfile.TarInfo("payload/" + name)
                    info.mode, info.mtime = 0o600, 0
                    if source.is_dir():
                        info.type, info.mode = tarfile.DIRTYPE, 0o700
                        tar.addfile(info)
                        manifest["files"].append(dict(path=name, kind="directory", size=0))
                        continue
                    selected = source
                    if sqlite_file(source):
                        selected = scratch / "snapshot.sqlite3"
                        snapshot_sqlite(source, selected)
                    info.size = selected.stat().st_size
                    total += info.size
                    if total > MAX_BYTES:
                        raise RecoveryError("Snapshot exceeds the supported backup limit")
                    with selected.open("rb") as content:
                        hashed = HashReader(content)
                        tar.addfile(info, hashed)
                    current = source.stat()
                    if (current.st_size, current.st_mtime_ns, current.st_ino) != (original.st_size, original.st_mtime_ns, original.st_ino):
                        raise RecoveryError("Source changed during snapshot; stop writers and retry")
                    manifest["files"].append(dict(path=name, kind="file", size=info.size, sha256=hashed.hash.hexdigest()))
                raw = json.dumps(manifest, sort_keys=True).encode("utf-8")
                if len(raw) > 32 * 1024**2:
                    raise RecoveryError("Manifest exceeds the supported limit")
                info = tarfile.TarInfo("manifest.json")
                info.size, info.mode = len(raw), 0o600
                tar.addfile(info, io.BytesIO(raw))
            stream.write(cipher.finalize())
            stream.write(cipher.tag)
            stream.flush()
            os.fsync(stream.fileno())
        for source, _, original in entries:
            current = regular(source)
            if (current.st_size, current.st_mtime_ns, current.st_ino) != (original.st_size, original.st_mtime_ns, original.st_ino):
                raise RecoveryError("Source changed before publication; stop writers and retry")
        # Atomic publication without replacing an existing archive, even under a racing writer.
        os.link(encrypted, output)
        protect(output)
    return dict(org=org, members=len(manifest["files"]), bytes=total, format=1)


def authenticate(archive, key_file, expected_org, plaintext):
    with archive.open("rb") as stream:
        if stream.read(len(MAGIC)) != MAGIC:
            raise RecoveryError("Unknown backup format")
        size = stream.read(1)
        if not size or not 5 <= size[0] <= 64:
            raise RecoveryError("Invalid backup header")
        org_raw = stream.read(size[0])
        org = org_raw.decode("ascii")
        nonce = stream.read(12)
        header = MAGIC + size + org_raw + nonce
        if not ORG.fullmatch(org) or org != expected_org or len(nonce) != 12:
            raise RecoveryError("Backup does not belong to the expected organisation")
        start = stream.tell()
        stream.seek(0, 2)
        length = stream.tell() - start - 16
        if not 0 < length < MAX_BYTES + 256 * 1024**2:
            raise RecoveryError("Invalid encrypted archive size")
        stream.seek(-16, 2)
        tag = stream.read(16)
        stream.seek(start)
        decryptor = Cipher(algorithms.AES(read_key(key_file)), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(header)
        remaining = length
        while remaining:
            block = stream.read(min(BLOCK, remaining))
            if not block:
                raise RecoveryError("Truncated archive")
            remaining -= len(block)
            plaintext.write(decryptor.update(block))
        plaintext.write(decryptor.finalize())  # authentication BEFORE any parsing/extraction
    plaintext.seek(0)


def validate_tar(plaintext, org):
    members, folded, metadata, total = {}, set(), None, 0
    with tarfile.open(fileobj=plaintext, mode="r:gz") as tar:
        for member in tar:
            if len(members) >= MAX_FILES + 1 or member.name.casefold() in folded:
                raise RecoveryError("Duplicate or excessive archive members")
            folded.add(member.name.casefold())
            if not member.isfile() and not member.isdir():
                raise RecoveryError("Links and special members cannot be restored")
            if member.name == "manifest.json":
                if not member.isfile() or not 0 < member.size <= 32 * 1024**2 or metadata is not None:
                    raise RecoveryError("Invalid manifest")
                metadata = json.load(tar.extractfile(member))
                continue
            if not member.name.startswith("payload/"):
                raise RecoveryError("Unexpected archive member")
            name = safe_name(member.name.removeprefix("payload/").rstrip("/"))
            if name in members:
                raise RecoveryError("Duplicate normalized member")
            total += member.size
            if member.size < 0 or total > MAX_BYTES:
                raise RecoveryError("Archive exceeds restoration limit")
            entry = dict(path=name, kind="directory" if member.isdir() else "file", size=member.size)
            if member.isfile():
                hashed = hashlib.sha256()
                stream = tar.extractfile(member)
                while block := stream.read(BLOCK):
                    hashed.update(block)
                entry["sha256"] = hashed.hexdigest()
            members[name] = entry
    if (not members or not isinstance(metadata, dict) or metadata.get("format") != 1 or metadata.get("org") != org
            or not isinstance(metadata.get("files"), list) or len(metadata["files"]) != len(members)):
        raise RecoveryError("Manifest mismatch")
    declared = {}
    for entry in metadata["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or entry["path"] in declared:
            raise RecoveryError("Invalid manifest member")
        declared[entry["path"]] = entry
    if declared != members:
        raise RecoveryError("Archive integrity mismatch")
    for name in members:
        for parent in PurePosixPath(name).parents:
            if str(parent) != "." and (str(parent) not in members or members[str(parent)]["kind"] != "directory"):
                raise RecoveryError("Invalid archive hierarchy")
    plaintext.seek(0)
    return dict(org=org, members=len(members), bytes=total, format=1)


def verify(archive: Path, key_file: Path, org: str, destination: Path | None = None):
    if destination is not None:
        destination = destination.absolute()
        if os.path.lexists(destination) or not destination.parent.is_dir():
            raise RecoveryError("Restore requires a NEW destination and an existing parent")
    with private_temp() as scratch:
        with tempfile.TemporaryFile(dir=scratch) as plaintext:
            authenticate(archive, key_file, org, plaintext)
            summary = validate_tar(plaintext, org)
            if destination is None:
                return summary
            with private_temp(destination.parent) as stage:
                result = stage / "restored"
                result.mkdir(mode=0o700)
                protect(result, directory=True)
                with tarfile.open(fileobj=plaintext, mode="r:gz") as tar:
                    for member in tar:
                        if member.name == "manifest.json":
                            continue
                        target = result / member.name.removeprefix("payload/").rstrip("/")
                        if member.isdir():
                            target.mkdir(mode=0o700, parents=True, exist_ok=True)
                        else:
                            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                            with target.open("xb") as output, tar.extractfile(member) as source:
                                protect(target)
                                while block := source.read(BLOCK):
                                    output.write(block)
                                output.flush()
                                os.fsync(output.fileno())
                if os.path.lexists(destination):
                    raise RecoveryError("Restore destination appeared during validation")
                os.rename(result, destination)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    generate = commands.add_parser("keygen")
    generate.add_argument("--output", type=Path, required=True)
    create = commands.add_parser("backup")
    create.add_argument("--source", action="append", required=True, help="public-component-label=path")
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--quiesced", action="store_true")
    for action in (create, commands.add_parser("verify"), commands.add_parser("restore")):
        action.add_argument("--key-file", type=Path, required=True)
        action.add_argument("--org", required=True)
        if action is not create:
            action.add_argument("--archive", type=Path, required=True)
            if action.prog.endswith("restore"):
                action.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "keygen":
            generate_key(args.output)
            result = {"backup_key_created": True}
        elif args.action == "backup":
            pairs = [item.split("=", 1) for item in args.source]
            if any(len(p) != 2 for p in pairs) or len({p[0] for p in pairs}) != len(pairs):
                raise RecoveryError("Unique component labels are required")
            result = backup({label: Path(path) for label, path in pairs}, args.output, args.key_file,
                            args.org, quiesced=args.quiesced)
        else:
            result = verify(args.archive, args.key_file, args.org, getattr(args, "destination", None))
    except Exception:
        # Do not put secret values, SQL, key bytes or operator paths in logs or exceptions.
        print("Recovery refused: check quiescence, key, integrity, organisation and NEW destination.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
