"""Private worker protocol: receive a local request, emit progress and a result file."""
import json
import logging
import os
from pathlib import Path
import sys

os.environ.setdefault("LOGURU_LEVEL", "ERROR")
logging.basicConfig(level=logging.INFO)
try:
    from loguru import logger
    logger.remove()
    logger.add(sys.stderr, level="ERROR")
except ImportError:
    pass

from aegis.json_utils import safe_results


def main(request_path):
    request = json.loads(Path(request_path).read_text(encoding="utf-8"))
    if request.get("input_only", False):
        from .input import analyze_scan
    else:
        from .static import analyze_scan

    def progress(scan_id, **changes):
        print("AEGIS_EVENT " + json.dumps({"scan_id": scan_id, "changes": changes}), flush=True)

    progress(request["scan_id"], worker_pid=os.getpid())
    from aegis.scans.activity import ScanActivity
    with ScanActivity(request["scan_id"], lambda activity: progress(request["scan_id"], activity=activity)):
        result = analyze_scan(request["scan_id"], Path(request["file_path"]), request["filename"],
                              request["ext"], request["use_jadx"], request["use_apktool"], update_job=progress, use_semgrep=request.get("use_semgrep", True))
    Path(request["output"]).write_text(json.dumps(safe_results(result), ensure_ascii=True), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
