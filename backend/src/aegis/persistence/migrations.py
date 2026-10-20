"""Explicit, backed-up adoption of the existing SQLite application schema."""
from datetime import datetime, timezone
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from alembic import command
from alembic.config import Config
from sqlalchemy import URL
from aegis.config import PROJECT_ROOT

BASELINE_REVISION = "0001"
REVISION = "0002"


def _backup_database(connection, path):
    if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise RuntimeError("Database integrity check failed; refusing schema migration")
    backup = path.with_name(path.name + ".before-v2-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".db")
    with closing(sqlite3.connect(backup)) as destination:
        connection.backup(destination)
        if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Database backup integrity check failed; refusing schema migration")
    return backup


def migrate_database_name(path):
    """Move a stopped legacy database to its Aegis name after a SQLite backup."""
    path = Path(path).resolve()
    legacy = path.with_name("cortex.db")
    if path.name != "aegis.db" or not legacy.is_file():
        return None
    if path.exists():
        raise FileExistsError("Both application database names exist; review them before startup")
    backup = path.with_name("aegis.db.before-name-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".db")
    with closing(sqlite3.connect(legacy, timeout=0)) as source:
        if source.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise RuntimeError("Stop all application database users before migrating its name")
        with closing(sqlite3.connect(backup)) as destination:
            source.backup(destination)
            if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Database backup integrity check failed")
    if any(Path(str(legacy) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise RuntimeError("Database sidecars remain; stop its users before migrating its name")
    legacy.rename(path)
    return str(backup)


def upgrade_database(path):
    path = Path(path).resolve()
    migrate_database_name(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    complete_baseline = False
    if path.is_file():
        with closing(sqlite3.connect(path)) as connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            if "alembic_version" in tables:
                row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
                if row and row[0] == REVISION:
                    return {"revision": REVISION, "backup": None}
                if not row or row[0] != BASELINE_REVISION:
                    raise RuntimeError("Unrecognized schema revision; review migrations before opening this database")
                backup = _backup_database(connection, path)
            elif tables:
                expected = json.loads((Path(__file__).resolve().parents[1] / "data/database-baseline.json").read_text(encoding="utf-8"))
                if not tables <= set(expected):
                    raise RuntimeError("Database tables do not match the preserved baseline; refusing automatic adoption")
                complete_baseline = tables == set(expected)
                for table in tables:
                    columns = expected[table]
                    actual = {row[1]: row[2] for row in connection.execute('PRAGMA table_info("'+table+'")')}
                    if actual != columns:
                        raise RuntimeError(f"Schema mismatch in {table}; restore/review before migration")
                index = connection.execute("SELECT sql FROM sqlite_master WHERE name='uniq_findings_key'").fetchone()
                if "findings" in tables and not index:
                    raise RuntimeError("Finding uniqueness index is missing; refusing baseline adoption")
                backup = _backup_database(connection, path)
    backend = PROJECT_ROOT / "backend" if (PROJECT_ROOT / "backend/alembic.ini").is_file() else PROJECT_ROOT
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", URL.create("sqlite", database=str(path)).render_as_string(hide_password=False).replace("%", "%%"))
    if backup and complete_baseline:
        command.stamp(config, BASELINE_REVISION)
    command.upgrade(config, "head")
    return {"revision": REVISION, "backup": str(backup) if backup else None}
