"""Versioned analysis-workspace backup. Credentials/integration secrets stay local."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile
import os
import shutil
import zipfile

from aegis.artifacts.paths import runtime_paths
from aegis.intake.archive import validate_members, copy_member

# Explicit allow-list: archive data cannot inject authentication or webhook settings.
_TABLES = ('findings', 'triage', 'scan_notes', 'finding_meta', 'finding_comments',
           'suppressions', 'ai_conversations', 'ai_messages', 'custom_rules', 'scan_policy')


def _digest(stream):
    return hashlib.file_digest(stream, 'sha256').hexdigest()


def export_workspace(out_path, reports_dir=None):
    from . import database as db
    db.init_db()
    with db.get_conn() as conn:
        conn.execute('BEGIN')
        metadata = {'version': 2, 'scans': [dict(r) for r in conn.execute('SELECT * FROM scans')],
                    'tables': {t: [dict(r) for r in conn.execute(f'SELECT * FROM {t}')] for t in _TABLES}}
    output = Path(out_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('metadata.json', json.dumps(metadata, default=str))
        for prefix, root in [('scans', db.RESULTS_DIR), ('artifacts', runtime_paths()['scans']),
                             ('reports', Path(reports_dir) if reports_dir else runtime_paths()['reports'])]:
            root = root.resolve()
            if not root.exists():
                continue
            for path in sorted(root.rglob('*')):
                if not path.is_file() or path.resolve() == output or (prefix == 'reports' and path.suffix.lower() == '.zip'):
                    continue
                if not path.resolve().is_relative_to(root):
                    raise ValueError('Workspace export encountered an external symbolic link')
                archive.write(path, str(Path(prefix) / path.relative_to(root)))
    with zipfile.ZipFile(output) as archive:
        hashes = {}
        for name in archive.namelist():
            with archive.open(name) as stream:
                hashes[name] = _digest(stream)
    with zipfile.ZipFile(output, 'a', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('manifest.json', json.dumps(hashes, sort_keys=True))
    return str(output)


def _sql_plan(conn, table, rows, *, relocate=False):
    """Validate all columns/conflicts before copying files or changing SQL."""
    schema = conn.execute(f'PRAGMA table_info({table})').fetchall()
    columns = {r['name'] for r in schema}
    primary = [r['name'] for r in sorted(schema, key=lambda r: r['pk']) if r['pk']]
    planned = []
    for raw in rows:
        if not isinstance(raw, dict) or set(raw) - columns:
            raise ValueError(f'Unsupported workspace columns in {table}')
        row = dict(raw)
        if relocate:
            from . import database as db
            db._results_path(row.get('scan_id'))  # Validate identity before extraction.
            row['result_path'] = str(db._results_path(row['scan_id']))
            row.setdefault('owner', '')
            row.setdefault('share_mode', 'private')  # Old archives cannot prove team visibility.
            if row['share_mode'] not in (None, 'private', 'team', 'shared'):
                raise ValueError('Invalid workspace visibility')
        if any(row.get(k) is None for k in primary):
            raise ValueError(f'Missing workspace primary key in {table}')
        query = ' AND '.join(f'"{k}"=?' for k in primary)
        old = conn.execute(f'SELECT * FROM {table} WHERE {query}', tuple(row[k] for k in primary)).fetchone()
        if old:
            ignored = {'result_path'} if relocate else set()
            if any(old[k] != v for k, v in row.items() if k not in ignored):
                raise ValueError(f'Workspace conflict in {table}; restore into a fresh runtime')
        else:
            planned.append(row)
    return planned


def _insert(conn, table, row):
    keys = list(row)
    columns = ','.join('"' + k + '"' for k in keys)
    placeholders = ','.join('?' for _ in keys)
    conn.execute(f'INSERT INTO {table} ({columns}) VALUES ({placeholders})', tuple(row[k] for k in keys))


def _publish_file(stage, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".restore-", delete=False) as output:
            temporary = Path(output.name)
            with stage.open("rb") as source:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def import_workspace(zip_path):
    from . import database as db
    db.init_db()
    report = {'imported': 0, 'skipped': 0, 'scan_ids': [], 'warnings': []}
    paths = runtime_paths()
    created = []
    with zipfile.ZipFile(zip_path) as archive:
        members = validate_members(archive)
        names = [m.filename for m in members if not m.is_dir()]
        if len(names) != len(set(names)):
            raise ValueError('Duplicate workspace archive entries')
        if archive.testzip() is not None:
            raise ValueError('Workspace archive CRC failure')
        metadata = json.loads(archive.read('metadata.json')) if 'metadata.json' in names else {}
        if not isinstance(metadata, dict):
            raise ValueError('Invalid workspace metadata')
        version = metadata.get('version', 1)
        if version not in (1, 2):
            raise ValueError('Unsupported workspace archive version')
        if version == 2:
            manifest = json.loads(archive.read('manifest.json'))
            if set(manifest) != set(names) - {'manifest.json'}:
                raise ValueError('Workspace integrity manifest entries differ')
            for name, digest in manifest.items():
                with archive.open(name) as stream:
                    if _digest(stream) != digest:
                        raise ValueError('Workspace integrity hash mismatch')
        else:
            report['warnings'].append('Legacy v1 archive may lack analyst state, SQL occurrence keys and privacy metadata; unknown visibility is restored private.')
        rows = metadata.get('scans') or []
        tables = metadata.get('tables') or {}
        if not isinstance(rows, list) or not isinstance(tables, dict) or set(tables) - set(_TABLES):
            raise ValueError('Invalid workspace metadata tables')
        if version == 2 and set(tables) != set(_TABLES):
            raise ValueError('Incomplete v2 analyst tables')
        if any(not isinstance(row, dict) for row in rows) or any(not isinstance(data, list) for data in tables.values()):
            raise ValueError('Invalid workspace metadata rows')
        scan_ids = [r.get('scan_id') for r in rows]
        if len(scan_ids) != len(set(scan_ids)):
            raise ValueError('Duplicate workspace scan metadata')
        for table in _TABLES:
            if any(not isinstance(row, dict) for row in tables.get(table, [])):
                raise ValueError('Invalid workspace analyst row')
        orphans = sum(row.get('scan_id') not in scan_ids for table in ('findings', 'triage', 'scan_notes', 'ai_conversations')
                      for row in tables.get(table, []))
        chats = {row.get('chat_id') for row in tables.get('ai_conversations', [])}
        orphans += sum(row.get('chat_id') not in chats for row in tables.get('ai_messages', []))
        if orphans:
            report['warnings'].append(f'{orphans} orphan analyst records retained; unregistered scan history requires manager review.')
        files = []
        # Validate targets and existing bytes before creating any result/artifact file.
        for name in names:
            if name in ('metadata.json', 'manifest.json'):
                continue
            parts = PurePosixPath(name).parts
            if parts[0] not in ('scans', 'artifacts', 'reports') or len(parts) < (2 if parts[0] == 'reports' else 3):
                raise ValueError('Invalid workspace archive layout')
            if parts[0] == 'reports':
                root = paths['reports']
            else:
                db._results_path(parts[1])
                root = db.RESULTS_DIR if parts[0] == 'scans' else paths['scans']
                if version == 1 and parts[0] == 'scans' and len(parts) > 3:
                    root = paths['scans']
            target = (root / Path(*parts[1:])).resolve()
            if not target.is_relative_to(root.resolve()):
                raise ValueError('Workspace archive path escaped storage')
            with archive.open(name) as stream:
                digest = _digest(stream)
            if target.exists():
                with target.open('rb') as stream:
                    if _digest(stream) != digest:
                        raise ValueError('Workspace file conflict; restore into a fresh runtime')
            else:
                files.append((name, target))
        for sid in scan_ids:
            db._results_path(sid)
            name = f'scans/{sid}/results.json'
            if name not in names:
                raise ValueError('Workspace scan metadata has no result file')
            result = json.loads(archive.read(name))
            if not isinstance(result, dict) or result.get('scan_id') != sid:
                raise ValueError('Workspace result identity mismatch')
        with db.get_conn() as conn:
            # One SQL transaction; reject conflicts before copying staged files.
            conn.execute('BEGIN IMMEDIATE')
            scan_plan = _sql_plan(conn, 'scans', rows, relocate=True) if version == 2 else []
            table_plan = {t: _sql_plan(conn, t, tables.get(t, [])) for t in _TABLES}
            try:
                # Staging verifies writes before publishing any newly-created file.
                with tempfile.TemporaryDirectory(prefix='aegis-restore-') as temporary:
                    staged = []
                    for index, (name, target) in enumerate(files):
                        stage = Path(temporary) / str(index)
                        copy_member(archive, archive.getinfo(name), stage)
                        staged.append((stage, target))
                    for row in scan_plan:
                        _insert(conn, 'scans', row)
                    if version == 1:
                        for row in rows:
                            sid = row['scan_id']
                            result = json.loads(archive.read(f'scans/{sid}/results.json'))
                            existing = conn.execute('SELECT owner,share_mode FROM scans WHERE scan_id=?', (sid,)).fetchone()
                            if existing:
                                expected_mode = row.get('share_mode', existing['share_mode'])
                                if expected_mode != existing['share_mode'] or row.get('owner',existing['owner']) != existing['owner']:
                                    raise ValueError('Workspace privacy conflict')
                            else:
                                db._write_projection(conn, result, str(db._results_path(sid)), occurrence_fallback=False)
                                conn.execute('UPDATE scans SET owner=?,share_mode=? WHERE scan_id=?',
                                             (row.get('owner') or '', row.get('share_mode') or 'private', sid))
                    for table in _TABLES:
                        for row in table_plan[table]:
                            _insert(conn, table, row)
                    for stage, target in staged:
                        _publish_file(stage, target)
                        created.append(target)
                    # Commit inside try so a failed SQL commit removes only our new files.
                    conn.commit()
            except BaseException:
                for target in reversed(created):
                    target.unlink(missing_ok=True)
                raise
        report.update(imported=len(rows), scan_ids=scan_ids)
    return report
