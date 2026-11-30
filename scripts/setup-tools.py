"""Explicit, repeatable tool install. Run with Python; never called by scans.

Downloads pinned official releases into tools. No PATH/global installation.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from aegis.intake.tools import TOOLS_ROOT; from aegis.intake.tools import JADX_VERSION; from aegis.intake.tools import APKTOOL_VERSION


def download(url, destination):
    print(f"Downloading {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "AegisDroid-tool-setup"})
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            output.write(chunk)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


def install():
    TOOLS_ROOT.mkdir(parents=True, exist_ok=True)
    manifest_path = TOOLS_ROOT / "install-manifest.json"
    records = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    jadx = TOOLS_ROOT / f"jadx-{JADX_VERSION}"
    apktool = TOOLS_ROOT / f"apktool-{APKTOOL_VERSION}.jar"
    urls = {
        "jadx": f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip",
        "apktool": f"https://github.com/iBotPeaches/Apktool/releases/download/v{APKTOOL_VERSION}/apktool_{APKTOOL_VERSION}.jar",
    }
    with tempfile.TemporaryDirectory(dir=TOOLS_ROOT) as scratch:
        root = Path(scratch)
        if not (jadx / "bin" / "jadx").is_file():
            archive = root / "jadx.zip"
            digest = download(urls["jadx"], archive)
            staging = root / "jadx"
            staging.mkdir()
            with zipfile.ZipFile(archive) as bundle:
                for item in bundle.infolist():
                    target = (staging / item.filename).resolve()
                    if not target.is_relative_to(staging.resolve()):
                        raise ValueError("Archive contains an unsafe extraction path")
                bundle.extractall(staging)
            if jadx.exists():
                raise RuntimeError(f"Incomplete tool directory exists: {jadx}; inspect it before retrying")
            staging.rename(jadx)
            for script in (jadx / "bin").iterdir():
                if script.suffix != ".bat" and os.name != "nt":
                    script.chmod(script.stat().st_mode | 0o111)
            records["jadx"] = {"version": JADX_VERSION, "url": urls["jadx"], "download_sha256": digest}
        if not apktool.is_file():
            downloaded = root / "apktool.jar"
            digest = download(urls["apktool"], downloaded)
            if not zipfile.is_zipfile(downloaded):
                raise ValueError("Downloaded Apktool is not a JAR")
            downloaded.rename(apktool)
            records["apktool"] = {"version": APKTOOL_VERSION, "url": urls["apktool"], "download_sha256": digest}
    manifest_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"Pinned tools installed in {TOOLS_ROOT}. Run python -m aegis.preflight --require-tools next.")


if __name__ == "__main__":
    install()
