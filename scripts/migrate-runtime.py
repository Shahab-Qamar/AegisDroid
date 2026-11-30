"""Copy a stopped legacy workspace into the new runtime layout.

Never removes/modifies the source. Refuses to overwrite an existing destination
database. Keep the app stopped until this command succeeds.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from aegis.artifacts.paths import runtime_paths


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def migrate(source, home):
    source = Path(source).resolve()
    paths = runtime_paths({"AEGIS_HOME": str(Path(home).resolve())})
    if paths["home"] == source or source in paths["home"].parents or paths["home"] in source.parents:
        raise ValueError("Source and runtime home must be separate directories")
    target_db = paths["data"] / "aegis.db"
    if target_db.exists():
        raise FileExistsError(f"Destination DB exists; refusing to overwrite: {target_db}")
    source_db = source / "aegis.db"
    if source_db.exists() and (source / "cortex.db").exists():
        raise FileExistsError("Both source database names exist; review them before importing")
    if not source_db.exists():
        source_db = source / "cortex.db"
    if not source_db.is_file():
        raise FileNotFoundError(source_db)
    paths["home"].mkdir(parents=True, exist_ok=True)
    pending = paths["home"] / "migration-in-progress.json"
    pending.write_text(json.dumps({"source": str(source)}), encoding="utf-8")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = paths["home"] / "backups" / stamp
    backup.mkdir(parents=True)
    with sqlite3.connect(source_db.as_uri() + "?mode=ro", uri=True) as old:
        with sqlite3.connect(backup / "aegis.db") as snapshot:
            old.backup(snapshot)
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup / "aegis.db", target_db)
    copied = []
    mappings = []

    def remember(old, new):
        mappings.append((str(old).replace("\\", "/"), str(new)))

    def copy_file(old, new):
        if old.is_symlink():
            raise ValueError(f"Refusing linked source file: {old}")
        if new.exists():
            if digest(old) != digest(new):
                raise FileExistsError(f"Destination conflict: {new}")
            return
        new.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(old, new)
        checksum = digest(old)
        if checksum != digest(new):
            raise IOError(f"Copy verification failed: {old}")
        copied.append({"source": str(old), "destination": str(new), "sha256": checksum})
        if len(copied) % 2000 == 0:
            print(f"Copied and verified {len(copied)} files", flush=True)

    def copy_tree(old, new):
        if not old.exists():
            return
        new.mkdir(parents=True, exist_ok=True)
        for entry in old.rglob("*"):
            if entry.is_symlink():
                raise ValueError(f"Refusing linked source entry: {entry}")
            if entry.is_file():
                copy_file(entry, new / entry.relative_to(old))

    # SQLite snapshot is authoritative; never copy a live WAL/SHM file.
    for entry in source.iterdir():
        if entry.is_file() and entry.name not in ("aegis.db", "aegis.db-wal", "aegis.db-shm",
                                                "cortex.db", "cortex.db-wal", "cortex.db-shm"):
            copy_file(entry, paths["data"] / entry.name)
    for name, key in (("uploads", "uploads"), ("reports", "reports"), ("jadx-state", "jadx_state")):
        copy_tree(source / name, paths[key])
        remember(source / name, paths[key])
    old_scans = source / "scans"
    remember(old_scans, paths["data"] / "scans")
    if old_scans.exists():
        for scan in old_scans.iterdir():
            if not scan.is_dir() or scan.is_symlink():
                continue
            for entry in scan.iterdir():
                if entry.is_dir():
                    destination = paths["scans"] / scan.name / entry.name
                    remember(entry, destination)
                    copy_tree(entry, destination)
                elif entry.is_file():
                    copy_file(entry, paths["data"] / "scans" / scan.name / entry.name)
    mappings.sort(key=lambda pair: len(pair[0]), reverse=True)

    def rewrite(value):
        if isinstance(value, dict):
            return {key: rewrite(item) for key, item in value.items()}
        if isinstance(value, list):
            return [rewrite(item) for item in value]
        if isinstance(value, str):
            normalized = value.replace("\\", "/")
            for old, new in mappings:
                if normalized.casefold() == old.casefold() or normalized.casefold().startswith(old.casefold() + "/"):
                    return str(Path(new) / Path(normalized[len(old):].lstrip("/")))
        return value

    for result_file in (paths["data"] / "scans").glob("*/results.json"):
        result = json.loads(result_file.read_text(encoding="utf-8"))
        result_file.write_text(json.dumps(rewrite(result), ensure_ascii=True), encoding="utf-8")
    with sqlite3.connect(target_db) as conn:
        before = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            cursor = conn.execute(f"SELECT rowid, * FROM {quoted}")
            columns = [item[0] for item in cursor.description][1:]
            for row in cursor.fetchall():
                updates = {}
                for column, value in zip(columns, row[1:]):
                    if not isinstance(value, str):
                        continue
                    try:
                        decoded = json.loads(value)
                        transformed = rewrite(decoded)
                        changed = json.dumps(transformed, ensure_ascii=True) if transformed != decoded else value
                    except (ValueError, TypeError):
                        changed = rewrite(value)
                    if changed != value:
                        updates[column] = changed
                if updates:
                    names = list(updates)
                    setters = ', '.join('"' + name.replace('"', '""') + '"=?' for name in names)
                    conn.execute(f"UPDATE {quoted} SET {setters} WHERE rowid=?", [updates[name] for name in names] + [row[0]])
        conn.commit()
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        after = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        assert before == after
    manifest = {"source": str(source), "home": str(paths["home"]), "backup": str(backup),
                "source_preserved": True, "scan_rows": after, "copied_files": len(copied),
                "database_integrity": "ok", "copies": copied}
    (backup / "migration-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (paths["home"] / "migration.json").write_text(json.dumps({key: value for key, value in manifest.items() if key != "copies"}, indent=2), encoding="utf-8")
    pending.unlink()
    return {key: value for key, value in manifest.items() if key != "copies"}


if __name__ == "__main__":
    import socket
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--home", required=True)
    args = parser.parse_args()
    with socket.socket() as probe:
        probe.settimeout(1)
        if probe.connect_ex(("127.0.0.1", 9005)) == 0:
            raise RuntimeError("Stop the app on port 9005 before migrating")
    print(json.dumps(migrate(args.source, args.home), indent=2))
