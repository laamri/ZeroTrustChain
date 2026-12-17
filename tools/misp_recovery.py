"""US-047 MISP SQL adapter. Passwords stay inside the DB container, never in host argv/logs.

Restore accepts authenticated archives only and refuses active applications, bind-mounted
database storage, externally owned volumes, nonempty databases and ordinary project names.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from recovery import RecoveryError, LABEL, private_temp, protect, verify

PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
DATABASE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
PASSWORD = 'export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"; '
DUMP = PASSWORD + 'exec mariadb-dump --user=root --single-transaction --routines --events --triggers --hex-blob --databases "$ZTC_RECOVERY_DB"'
IMPORT = PASSWORD + 'exec mariadb --user=root'
COUNT = PASSWORD + 'exec mariadb --user=root --batch --skip-column-names -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=\'$ZTC_RECOVERY_DB\'"'


class MispDatabase:
    def __init__(self, project, files, env_file, database="misp"):
        if not PROJECT.fullmatch(project) or not DATABASE.fullmatch(database):
            raise RecoveryError("Invalid project or database")
        self.project, self.database = project, database
        self.compose = ["docker", "compose", "-p", project, "--env-file", str(Path(env_file).resolve())]
        for path in files:
            self.compose += ["-f", str(Path(path).resolve())]

    @staticmethod
    def call(command, *, input=None, output=None):
        incoming = {"input": input} if isinstance(input, bytes) else {"stdin": input}
        result = subprocess.run(command, **incoming, stdout=output or subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode:
            error = RecoveryError("Database command failed; no SQL or credentials are logged")
            error.diagnostic = result.stderr
            raise error
        return result.stdout

    def exec(self, script, *, input=None, output=None):
        return self.call([*self.compose, "exec", "-T", "-e", f"ZTC_RECOVERY_DB={self.database}", "db", "sh", "-c", script],
                         input=input, output=output)

    def dump(self, output: Path, *, quiesced=False):
        if not quiesced or os.path.lexists(output):
            raise RecoveryError("Stop MISP writers and select a NEW SQL snapshot file")
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with private_temp(output.parent) as temporary:
            sql = temporary / "misp.sql"
            with sql.open("xb") as stream:
                protect(sql)
                self.exec(DUMP, output=stream)
                stream.flush()
                os.fsync(stream.fileno())
            if sql.stat().st_size == 0:
                raise RecoveryError("Empty database dump")
            os.link(sql, output)
            protect(output)

    def require_isolated_empty(self):
        if not self.project.startswith("ztc-restore-"):
            raise RecoveryError("Database restoration is restricted to ztc-restore-* projects")
        services = self.call([*self.compose, "ps", "--services", "--status", "running"]).decode().split()
        if services != ["db"]:
            raise RecoveryError("Only the isolated DB service may be running during restore")
        container = self.call([*self.compose, "ps", "-q", "db"]).decode().strip()
        if not re.fullmatch(r"[a-f0-9]{12,64}", container):
            raise RecoveryError("Unexpected database container identity")
        mounts = json.loads(self.call(["docker", "inspect", "--format", "{{json .Mounts}}", container]))
        data = [mount for mount in mounts if mount["Destination"] == "/var/lib/mysql"]
        if (len(data) != 1 or data[0]["Type"] != "volume"
                or not data[0]["Name"].startswith(self.project + "_")):
            raise RecoveryError("Database storage must be an isolated project-owned named volume")
        label = self.call(["docker", "volume", "inspect", "--format",
                           '{{index .Labels "com.docker.compose.project"}}', data[0]["Name"]]).decode().strip()
        if label != self.project:
            raise RecoveryError("Database volume belongs to another project")
        if self.exec(COUNT).strip() != b"0":
            raise RecoveryError("A nonempty database is never overwritten")

    def restore(self, archive, key_file, org, component="misp-sql"):
        if not LABEL.fullmatch(component):
            raise RecoveryError("Invalid SQL component")
        # Authentication and complete member validation precede ANY SQL import.
        with private_temp() as temporary:
            recovered = temporary / "verified"
            verify(archive, key_file, org, recovered)
            sql = recovered / component
            if not sql.is_file():
                raise RecoveryError("Expected SQL component is absent")
            databases = set()
            with sql.open("rb") as stream:
                for line in stream:
                    if line.startswith(b"USE "):
                        match = re.fullmatch(rb"USE `([a-z][a-z0-9_]{0,63})`;\s*", line)
                        if not match:
                            raise RecoveryError("Unexpected SQL database selector")
                        databases.add(match.group(1).decode())
            if databases != {self.database}:
                raise RecoveryError("SQL dump is for a different database")
            self.require_isolated_empty()
            with sql.open("rb") as stream:
                self.exec(IMPORT, input=stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("dump", "restore-db"))
    parser.add_argument("--project", required=True)
    parser.add_argument("--compose-file", type=Path, action="append", required=True)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--database", default="misp")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--quiesced", action="store_true")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--org")
    parser.add_argument("--component", default="misp-sql")
    args = parser.parse_args()
    try:
        db = MispDatabase(args.project, args.compose_file, args.env_file, args.database)
        if args.action == "dump":
            if args.output is None:
                raise RecoveryError("A SQL output file is required")
            db.dump(args.output, quiesced=args.quiesced)
        else:
            if not all((args.archive, args.key_file, args.org)):
                raise RecoveryError("An authenticated organisation backup is required")
            db.restore(args.archive, args.key_file, args.org, args.component)
    except Exception:
        print("MISP recovery refused: check snapshot integrity, DB availability and isolated empty storage.", file=sys.stderr)
        return 1
    print(json.dumps({"operation": args.action, "completed": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
