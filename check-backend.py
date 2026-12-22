"""Run backend checks against disposable storage, never the analyst workspace."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PATH_OVERRIDES = ("AEGIS_DATA_DIR", "CORTEX_DATA_DIR", "UPLOAD_DIR", "REPORT_DIR",
                  "AEGIS_SCAN_DIR", "CORTEX_SCAN_DIR", "AEGIS_TEMP_DIR", "AEGIS_CACHE_DIR",
                  "AEGIS_LOG_DIR", "AEGIS_JADX_STATE_DIR", "CORTEX_JADX_STATE_DIR")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="aegis-check-") as temporary:
        env = {k: v for k, v in os.environ.items() if k not in PATH_OVERRIDES}
        env.update(AEGIS_HOME=temporary, PYTHONIOENCODING="utf-8")
        # Do not let a local .env restore production paths after overrides are removed.
        for key, folder in (("AEGIS_DATA_DIR", "data"), ("AEGIS_SCAN_DIR", "artifacts"),
                            ("UPLOAD_DIR", "uploads"), ("REPORT_DIR", "reports"),
                            ("AEGIS_TEMP_DIR", "tmp"), ("AEGIS_CACHE_DIR", "cache"),
                            ("AEGIS_LOG_DIR", "logs"), ("AEGIS_JADX_STATE_DIR", "cache/jadx")):
            env[key] = str(Path(temporary) / folder)
        result = subprocess.run([sys.executable, "-m", "pytest", *(sys.argv[1:] or ["tests", "-q"])],
                                cwd=ROOT / "backend", env=env)
    raise SystemExit(result.returncode)
