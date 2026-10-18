"""Resolve tool argv without a shell, installation, or scan-time downloads."""
from __future__ import annotations

from aegis.config import load_configuration as _load_configuration
_load_configuration()

import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from aegis.config import PROJECT_ROOT
TOOLS_ROOT = PROJECT_ROOT / "tools"
JADX_VERSION = "1.5.0"
APKTOOL_VERSION = "2.9.3"


@dataclass(frozen=True)
class Tool:
    name: str
    argv: tuple[str, ...] = ()
    error: str = ""

    def probe(self, env=None):
        if self.error or not self.argv:
            return {"available": False, "command": list(self.argv), "version": "", "error": self.error or "Tool not found"}
        try:
            result = subprocess.run(
                [*self.argv, "-version" if self.name == "java" else "--version"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=30, env=env,
                cwd=(env.get("AEGIS_JADX_STATE_DIR") if self.name == "jadx" and env else None),
            )
            output = (result.stdout + "\n" + result.stderr).strip()
            # A version probe must succeed AND identify a version; error text
            # containing the word 'apktool' is never availability evidence.
            ok = result.returncode == 0 and bool(re.search(r"\d+\.\d+", output))
            return {"available": ok, "command": list(self.argv),
                    "version": output[:300] if ok else "",
                    "error": "" if ok else f"Version probe exited {result.returncode}: {output[:300]}"}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"available": False, "command": list(self.argv), "version": "", "error": str(exc)}


def _executable(value):
    path = Path(value).expanduser()
    if path.is_file():
        return str(path.resolve())
    return shutil.which(value)


def resolve_java():
    explicit = os.environ.get("JAVA_PATH", "").strip()
    if explicit:
        found = _executable(explicit)
        return Tool("java", (found,)) if found else Tool("java", error=f"JAVA_PATH not found: {explicit}")
    home = os.environ.get("JAVA_HOME", "").strip()
    if home:
        candidate = Path(home) / "bin" / ("java.exe" if sys.platform == "win32" else "java")
        if candidate.is_file():
            return Tool("java", (str(candidate),))
    found = shutil.which("java")
    return Tool("java", (found,)) if found else Tool("java", error="Java missing; set JAVA_PATH or JAVA_HOME")


def _launcher(name, value):
    found = _executable(value)
    if not found:
        return Tool(name, error=f"{name} launcher not found: {value}")
    path = Path(found)
    if path.suffix.lower() == ".jar":
        java = resolve_java()
        return Tool(name, (*java.argv, "-jar", found), java.error)
    if sys.platform == "win32" and path.suffix.lower() in (".bat", ".cmd"):
        # Standard JADX distribution: same main class/default heap as launcher.
        # Direct Java also allows safe paths with spaces and shell metacharacters.
        java = resolve_java()
        if java.error:
            return Tool(name, error=java.error)
        if name == "jadx":
            lib = path.parent.parent / "lib"
            if lib.is_dir() and any(lib.glob("*.jar")):
                try:
                    extra = shlex.split(os.environ.get("JAVA_OPTS", ""), posix=True)
                    extra += shlex.split(os.environ.get("JADX_OPTS", ""), posix=True)
                except ValueError as exc:
                    return Tool(name, error=f"Invalid JAVA_OPTS: {exc}")
                heap = os.environ.get("AEGIS_JADX_HEAP", "").strip()
                if re.fullmatch(r"\d+[kmgtKMGT]", heap):
                    extra.append(f"-Xmx{heap}")
                return Tool(name, (*java.argv, "-Xms256M", "-XX:MaxRAMPercentage=70.0", "-Djdk.util.zip.disableZip64ExtraFieldValidation=true", *extra,
                                   "-cp", str(lib / "*"), "jadx.cli.JadxCLI"))
        elif name == "apktool":
            jar = path.with_name("apktool.jar")
            if jar.is_file():
                return Tool(name, (*java.argv, "-jar", str(jar)))
        return Tool(name, error=f"Unsupported {name} batch layout: {found}; use a standard distribution or JAR override")
    return Tool(name, (found,))


def resolve_tool(name, override=None):
    if name == "java":
        return resolve_java()
    if name not in ("jadx", "apktool"):
        raise ValueError(f"Unsupported tool: {name}")
    explicit = override if override is not None else os.environ.get(f"{name.upper()}_PATH", "").strip()
    if explicit:
        return _launcher(name, explicit)
    if name == "apktool" and os.environ.get("APKTOOL_JAR_PATH", "").strip():
        return _launcher(name, os.environ["APKTOOL_JAR_PATH"].strip())
    managed = (TOOLS_ROOT / f"jadx-{JADX_VERSION}" / "bin" / ("jadx.bat" if sys.platform == "win32" else "jadx")) if name == "jadx" else TOOLS_ROOT / f"apktool-{APKTOOL_VERSION}.jar"
    if managed.is_file():
        return _launcher(name, str(managed))
    found = shutil.which(name)
    if found:
        return _launcher(name, found)

    # Compatibility with existing Linux images containing only the known JAR.
    if name == "apktool" and sys.platform != "win32" and Path("/usr/local/bin/apktool.jar").is_file():
        return _launcher(name, "/usr/local/bin/apktool.jar")
    return Tool(name, error=f"{name} missing; install pinned tools with scripts/setup-tools.py or set {name.upper()}_PATH")
