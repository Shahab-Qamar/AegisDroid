"""Atomic JSON result persistence shared by initial and full analysis."""
import json
import os
from pathlib import Path
import tempfile


def write_bytes_file(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".result-", suffix=".tmp", dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return str(path)


def write_results_file(path, results):
    return write_bytes_file(path, json.dumps(results, default=str).encode("utf-8"))
