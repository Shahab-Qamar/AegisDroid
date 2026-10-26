"""Durable local jobs and bounded execution; importing this module starts nothing."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
from aegis.persistence.connections import connect as _connect
from threading import RLock

from aegis.artifacts.paths import runtime_paths

log = logging.getLogger("aegis.jobs")


class QueueFull(Exception):
    pass


class JobManager:
    def __init__(self, path=None, runner=None, max_workers=None, max_pending=None, *, result_loader=None):
        self._path_override = path
        self.runner = runner
        self.result_loader = result_loader
        self.max_workers = max_workers
        self.max_pending = max_pending
        self._lock = RLock()
        self._executor = None
        self._lease = None

    @contextmanager
    def _connection(self):
        connection = _connect(str(self.path), timeout=15)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _acquire_lease(self):
        # One API process owns the local executor; fail instead of duplicating work.
        self._lease = self.path.with_suffix(".lock").open("a+b")
        try:
            if self.path.with_suffix(".lock").stat().st_size == 0:
                self._lease.write(b"0")
                self._lease.flush()
            self._lease.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self._lease.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            self._lease.close()
            self._lease = None
            raise RuntimeError("Scan jobs are owned by another process; use one API worker") from error

    def start(self):
        with self._lock:
            if self._executor is not None:
                return
            self.path = Path(self._path_override or runtime_paths()["data"] / "scan-jobs.sqlite3")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.max_workers = int(self.max_workers if self.max_workers is not None else os.environ.get("AEGIS_MAX_CONCURRENT_SCANS", "3"))
            self.max_pending = int(self.max_pending if self.max_pending is not None else os.environ.get("AEGIS_MAX_PENDING_SCANS", "10"))
            if self.max_workers < 1 or self.max_pending < 0:
                raise ValueError("Scan concurrency must be positive and pending capacity nonnegative")
            self._acquire_lease()
            try:
                with self._connection() as connection:
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.execute("CREATE TABLE IF NOT EXISTS scan_jobs (scan_id TEXT PRIMARY KEY, status TEXT NOT NULL, payload TEXT NOT NULL)")
                    connection.execute("CREATE INDEX IF NOT EXISTS jobs_status ON scan_jobs(status)")
                if self.runner is None:
                    from aegis.workers.static import run_isolated_scan_job
                    self.runner = run_isolated_scan_job
                pending = []
                # Running work is not replayed: a crash may have interrupted a tool.
                for row in self._rows("running"):
                    saved = None
                    try:
                        if self.result_loader is not None:
                            saved = self.result_loader(row["scan_id"])
                        else:
                            from aegis.persistence.database import get_conn; from aegis.persistence.database import get_scan_results
                            with get_conn() as connection:
                                committed = connection.execute("SELECT status FROM scans WHERE scan_id=?", (row["scan_id"],)).fetchone()
                            if committed and committed[0] == "completed":
                                saved = get_scan_results(row["scan_id"])
                    except Exception:
                        log.exception("Could not reconcile interrupted scan %s", row["scan_id"])
                    if saved:
                        self.update(row["scan_id"], status="completed", stage="completed", progress=100,
                                    message="Saved analysis recovered after restart",
                                    findings_count=len(saved.get("findings", [])))
                    else:
                        self.update(row["scan_id"], status="failed", stage="failed",
                                    message="Scan interrupted by application restart. Submit the APK again.",
                                    detail="interrupted_by_restart")
                    request = row.get("_request", {})
                    path = Path(request.get("file_path", ""))
                    if path.resolve().parent == runtime_paths()["uploads"].resolve() and path.is_file():
                        path.unlink()
                for row in self._rows("queued"):
                    request = row["_request"]
                    path = Path(request["file_path"])
                    if path.is_file() and path.resolve().parent == runtime_paths()["uploads"].resolve():
                        pending.append((row["scan_id"], request))
                    else:
                        self.update(row["scan_id"], status="failed", stage="failed",
                                    message="Queued APK is missing; submit it again.", detail="missing_upload")
                self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="aegis-scan")
            except Exception:
                self.shutdown()
                raise
        try:
            for scan_id, request in pending:
                self._executor.submit(self._run, scan_id, request)
        except Exception:
            self.shutdown()
            raise

    def _rows(self, status=None):
        with self._connection() as connection:
            query = "SELECT payload FROM scan_jobs"
            rows = connection.execute(query + (" WHERE status=?" if status else "") + " ORDER BY rowid",
                                      (status,) if status else ()).fetchall()
        return [json.loads(row[0]) for row in rows]

    def _read(self, scan_id):
        with self._connection() as connection:
            row = connection.execute("SELECT payload FROM scan_jobs WHERE scan_id=?", (scan_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def update(self, scan_id, **changes):
        with self._lock:
            row = self._read(scan_id) or {"scan_id": scan_id, "created_at": datetime.now(timezone.utc).isoformat()}
            changes.pop("result", None)  # Full results belong to the existing result store.
            row.update(changes, updated_at=datetime.now(timezone.utc).isoformat())
            with self._connection() as connection:
                connection.execute("INSERT INTO scan_jobs VALUES (?, ?, ?) ON CONFLICT(scan_id) DO UPDATE SET status=excluded.status, payload=excluded.payload",
                                   (scan_id, row["status"], json.dumps(row)))
            return {key: value for key, value in row.items() if key != "_request"}

    def get(self, scan_id):
        if self._executor is None:
            return None
        with self._lock:
            row = self._read(scan_id)
            if not row:
                return None
            row.pop("_request", None)
            if row["status"] == "queued":
                row["queue_position"] = self.queue_position(scan_id)
            return row

    def submit(self, scan_id, file_path, filename, ext, platform, use_jadx, use_apktool, *, owner="", use_semgrep=True):
        with self._lock:
            if self._executor is None:
                raise RuntimeError("Scan job service is not running")
            if len(self.active_ids()) >= self.max_workers + self.max_pending:
                raise QueueFull("Scan queue is full. Wait for a scan to finish and retry.")
            request = {"file_path": str(file_path), "filename": filename, "ext": ext,
                       "use_jadx": use_jadx, "use_apktool": use_apktool, "use_semgrep": use_semgrep}
            self.update(scan_id, status="queued", stage="queued", progress=6,
                        message="Upload received", filename=filename, platform=platform, owner=owner, _request=request)
            try:
                self._executor.submit(self._run, scan_id, request)
            except Exception:
                self.update(scan_id, status="failed", stage="failed", message="Could not schedule scan")
                raise
            return self.get(scan_id)

    def _run(self, scan_id, request):
        try:
            self.update(scan_id, status="running", stage="preparing", progress=10)
            from aegis.scans.activity import ScanActivity
            with ScanActivity(scan_id, lambda activity: self.update(scan_id, activity=activity)):
                self.runner(scan_id, Path(request["file_path"]), request["filename"], request["ext"],
                            request["use_jadx"], request["use_apktool"],
                            update_job=self.update, active_ids=self.active_ids,
                            **({"use_semgrep": False} if not request.get("use_semgrep", True) else {}))
        except Exception:
            log.exception("Scan job %s failed outside the analyzer", scan_id)
            self.update(scan_id, status="failed", stage="failed", message="Scan execution failed")

    def queue_status(self):
        with self._lock:
            queued = [row["scan_id"] for row in self._rows("queued")]
            running = [row["scan_id"] for row in self._rows("running")]
            return {"max_concurrent": self.max_workers, "max_pending": self.max_pending,
                    "queued_count": len(queued), "running_count": len(running),
                    "queued": queued, "running": running}

    def queue_position(self, scan_id):
        queued = self.queue_status()["queued"]
        return queued.index(scan_id) + 1 if scan_id in queued else None

    def active_ids(self):
        status = self.queue_status()
        return set(status["queued"] + status["running"])

    def forget(self, scan_id):
        with self._lock:
            if scan_id in self.active_ids():
                raise ValueError("An active scan cannot be deleted")
            with self._connection() as connection:
                connection.execute("DELETE FROM scan_jobs WHERE scan_id=?", (scan_id,))

    def shutdown(self):
        # Do not hold the state lock while workers finish their final updates.
        executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=True)
        if self._lease is not None:
            self._lease.close()
            self._lease = None
