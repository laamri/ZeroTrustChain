"""US-047: encrypted recovery with real MariaDB/MISP schema and real CTI packet crypto.

Disposable Compose projects only. MISP HTTP and Besu are not started; index logs are simulated.
No operator database, key, volume or validator is inspected or changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import recovery
from misp_recovery import MispDatabase, PASSWORD


def run(command, *, data=None):
    result = subprocess.run(command, input=data, capture_output=True, check=False)
    if result.returncode:
        error = recovery.RecoveryError('Isolated test command failed; no credentials or data are printed')
        error.diagnostic = result.stderr
        raise error
    return result.stdout


def sql_value(value):
    if value is None: return 'NULL'
    if isinstance(value, (int, bool)): return str(int(value))
    if value == '': return "''"
    return "CONVERT(0x" + str(value).encode('utf-8').hex() + " USING utf8mb4)"


def query(db, sql):
    return db.exec(PASSWORD +
                   'exec mariadb --user=root --batch --skip-column-names', input=sql.encode())


def insert(db, table, values):
    description = query(db, f'USE `{db.database}`; DESCRIBE `{table}`;').decode().splitlines()
    fields = {}
    for line in description:
        name, kind, nullable, key, default, extra = line.split('\t')
        if not re.fullmatch('[a-z][a-z0-9_]*', name): raise recovery.RecoveryError('Unexpected schema column')
        if name in values:
            fields[name] = values[name]
        elif nullable == 'NO' and default == 'NULL' and 'auto_increment' not in extra:
            fields[name] = 0 if any(t in kind for t in ('int', 'decimal', 'float', 'double')) else ''
    fields.update({name: value for name, value in values.items() if any(line.startswith(name + '\t') for line in description)})
    statement = f'USE `{db.database}`; INSERT INTO `{table}` (' + ','.join(f'`{n}`' for n in fields) + ') VALUES ('
    statement += ','.join(sql_value(value) for value in fields.values()) + ');'
    query(db, statement)


def seed_event(db, event, org):
    insert(db, 'events', dict(id=1, org_id=org, orgc_id=1, user_id=1, uuid=event['uuid'],
        info=event['info'], date=event.get('date', '2026-12-17'), analysis=event.get('analysis', 0),
        threat_level_id=event.get('threat_level_id', 4), sharing_group_id=0, distribution=0,
        attribute_count=len(event.get('Attribute', []))))
    for i, attribute in enumerate(event.get('Attribute', []), 1):
        insert(db, 'attributes', dict(id=i, event_id=1, uuid=attribute['uuid'], type=attribute['type'],
            category=attribute.get('category', 'Other'), value1=attribute['value'], value2='',
            to_ids=attribute.get('to_ids', False), distribution=5, sharing_group_id=0,
            comment=attribute.get('comment', ''), object_id=0, object_relation=''))
    for i, tag in enumerate(event.get('Tag', []), 1):
        insert(db, 'tags', dict(id=i, name=tag['name'], colour='#ffffff', exportable=1, org_id=0, user_id=0))
        insert(db, 'event_tags', dict(id=i, event_id=1, tag_id=i, local=0))


def fingerprints(db):
    select = f'USE `{db.database}`; '
    return [query(db, select + sql) for sql in (
        "SELECT uuid,SHA2(info,256),org_id FROM events ORDER BY id;",
        "SELECT uuid,type,category,SHA2(CONCAT(value1,value2),256),to_ids FROM attributes ORDER BY id;",
        "SELECT tags.name FROM event_tags JOIN tags ON tags.id=event_tags.tag_id ORDER BY tags.name;")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='ztc-recovery:us047')
    parser.add_argument('--report', type=Path, default=ROOT / 'reports/us047-recovery.json')
    parser.add_argument('--diagnostics', type=Path, help='Private diagnostic file OUTSIDE the repository; never publish it')
    args = parser.parse_args()
    if args.diagnostics and (args.diagnostics.resolve() == ROOT or ROOT in args.diagnostics.resolve().parents):
        parser.error('Private diagnostics must remain outside the repository')
    revision = run(['git', 'rev-parse', 'HEAD']).decode().strip()
    lock = json.loads((ROOT / 'infra/misp/images.lock.json').read_text())['images']
    report = dict(story='US-047', revision=revision, passed=False, checks=[],
        topology=dict(mariadb='real disposable source and restore instances', misp='real pinned SQL schema; HTTP not exercised',
                      packets='real Sharing and CTI crypto/metadata', registry='simulated confirmed logs; no Besu node'),
        images=dict(database=lock['database']['image'], core=lock['core']['image']))
    report['source_sha256'] = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in (
        'tools/recovery.py', 'tools/misp_recovery.py', 'scripts/e2e_backup_restore.py',
        'tests/recovery/fixture.py', 'tests/recovery/Dockerfile', 'infra/recovery/docker-compose.yml')}
    source_project, target_project = 'ztc-backup-test-' + secrets.token_hex(4), 'ztc-restore-test-' + secrets.token_hex(4)
    phase = 'initialization'
    with recovery.private_temp() as temp:
        env_file = temp / 'database.env'
        password = secrets.token_urlsafe(32)
        env_file.write_text('RECOVERY_DB_PASSWORD=' + password + '\n', encoding='utf-8')
        recovery.protect(env_file)
        compose_file = ROOT / 'infra/recovery/docker-compose.yml'
        def compose(project):
            return ['docker', 'compose', '-p', project, '--env-file', str(env_file), '-f', str(compose_file)]
        def fixture(action, root, expected=None):
            uid = f'{os.getuid()}:{os.getgid()}' if os.name != 'nt' else '0:0'
            command = ['docker', 'run', '--rm', '--read-only', '--network', 'none', '--tmpfs', '/tmp', '--user', uid,
                       '--mount', f'type=bind,source={temp},target=/lab', args.image,
                       'python', '-B', 'tests/recovery/fixture.py', action, '--root', '/lab/' + root]
            if expected: command += ['--expected', '/lab/' + expected]
            return run(command)
        started = []
        try:
            phase = 'prepare real packet and import fixtures'
            (temp / 'source').mkdir()
            fixture('prepare', 'source')
            expected = json.loads((temp / 'source/expected.json').read_text())
            phase = 'start isolated database source'
            started.append(source_project)
            run([*compose(source_project), 'up', '-d', '--wait', '--wait-timeout', '120'])
            phase = 'load pinned MISP schema'
            schema = run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'cat', lock['core']['image'],
                          '/var/www/MISP/INSTALL/MYSQL.sql'])
            report['misp_schema_sha256'] = hashlib.sha256(schema).hexdigest()
            before = {}
            for side, event in (('a', expected['source_event']), ('b', expected['imported_event'])):
                db = MispDatabase(source_project, [compose_file], env_file, f'misp_{side}')
                phase = 'create source database ' + side
                query(db, f'CREATE DATABASE misp_{side};')
                phase = 'load MISP schema ' + side
                db.exec(PASSWORD + 'exec mariadb --user=root "$ZTC_RECOVERY_DB"',
                        input=schema)
                phase = 'seed synthetic MISP event ' + side
                seed_event(db, event, 1 if side == 'a' else 2)
                before[side] = fingerprints(db)
                phase = 'quiesced SQL snapshot and encrypted organisation backup'
                db.dump(temp / f'source/org-{side}/misp.sql', quiesced=True)
            key = temp / 'backup.key'
            recovery.generate_key(key)
            for side in ('a', 'b'):
                phase = 'encrypted organisation backup ' + side
                base = temp / f'source/org-{side}'
                recovery.backup({'sharing': base / 'sharing', 'keys': base / 'keys', 'misp-sql': base / 'misp.sql'},
                    temp / f'org-{side}.ztcb', key, f'org-{side}', quiesced=True)
            report['checks'].append(dict(scenario='encrypted-quiesced-A-B-backups', passed=True))
            phase = 'simulate local data loss'
            run([*compose(source_project), 'down', '--volumes'])
            started.remove(source_project)
            source, lost = temp / 'source', temp / 'lost-source'
            if source.resolve().parent != temp.resolve() or lost.exists(): raise recovery.RecoveryError('Unexpected test paths')
            source.rename(lost)
            phase = 'restore into new files and project-owned empty MariaDB'
            restored = temp / 'restored'; restored.mkdir()
            started.append(target_project)
            run([*compose(target_project), 'up', '-d', '--wait', '--wait-timeout', '120'])
            for side in ('a', 'b'):
                recovery.verify(temp / f'org-{side}.ztcb', key, f'org-{side}', restored / f'org-{side}')
                db = MispDatabase(target_project, [compose_file], env_file, f'misp_{side}')
                db.restore(temp / f'org-{side}.ztcb', key, f'org-{side}')
                if fingerprints(db) != before[side]: raise recovery.RecoveryError('Restored MISP rows or provenance differ')
                report['checks'].append(dict(scenario=f'org-{side}-MISP-event-attributes-provenance-restored', passed=True))
                try: db.restore(temp / f'org-{side}.ztcb', key, f'org-{side}')
                except recovery.RecoveryError: pass
                else: raise recovery.RecoveryError('Nonempty database was overwritten')
            phase = 'verify crypto, import links and index reconstruction'
            result = json.loads(fixture('check', 'restored', 'lost-source/expected.json'))
            for name, value in result.items():
                if name != 'registry': report['checks'].append(dict(scenario=name, observed=value, passed=(value is True or name == 'duplicate_index_events' and value is False)))
            if not all(c['passed'] for c in report['checks']): raise recovery.RecoveryError('Workflow check failed')
            report['checks'].append(dict(scenario='nonempty-database-refused', passed=True))
            phase = 'reject corrupted archive before SQL import'
            damaged = temp / 'corrupt.ztcb'
            data = bytearray((temp / 'org-a.ztcb').read_bytes()); data[-1] ^= 1; damaged.write_bytes(data)
            db = MispDatabase(target_project, [compose_file], env_file, 'misp_a')
            try: db.restore(damaged, key, 'org-a')
            except Exception: pass
            else: raise recovery.RecoveryError('Corruption was accepted')
            if fingerprints(db) != before['a']: raise recovery.RecoveryError('Corruption affected restored database')
            report['checks'].append(dict(scenario='corruption-refused-without-DB-modification', passed=True))
            report['passed'] = True
        except Exception as error:
            report.update(failure_phase=phase, failure_type=type(error).__name__)
            if args.diagnostics:
                with args.diagnostics.open('xb') as diagnostic:
                    recovery.protect(args.diagnostics)
                    diagnostic.write(getattr(error, 'diagnostic', traceback.format_exc().encode()))
            print('US-047 failed during: ' + phase, file=sys.stderr)
        finally:
            report['cleanup_completed'] = True
            for project in reversed(started):
                try:
                    run([*compose(project), 'down', '--volumes', '--remove-orphans'])
                except Exception:
                    report.update(passed=False, cleanup_completed=False, failure_phase='owned test project cleanup')
                    print('US-047: an owned test project could not be cleaned up', file=sys.stderr)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"US-047: {len(report['checks'])} checks; passed={report['passed']}")
    return 0 if report['passed'] else 1


if __name__ == '__main__': raise SystemExit(main())
