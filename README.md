```markdown
# Aegis Droid

An Android application security assessment platform developed as a Final Year Project. It lets you upload an APK, run automated security analysis, review findings with supporting evidence, and generate structured reports through a web workspace.

## Features

* **APK Intake & Decompilation:** Prepares and extracts Android application packages for inspection using automated tooling.
* **Static Security Analysis:** Reviews manifests, components, permissions, certificates, network configurations, code patterns, native libraries, dependencies, and potential hardcoded secrets.
* **Risk Prioritization & Correlation:** Combines related findings, highlights potential attack paths, assigns confidence scores, and maps results to security standards.
* **Reporting & Exports:** Produces readable security summaries along with standard export formats for further review.
* **Runtime Observation (Optional):** Supports optional Android device checks and guided component inspection when a device is connected.
* **Web Workspace & Access Control:** React-based interface with dashboards, scan history, source browsing, finding review, custom rules, webhooks, and role-based user accounts.

## Prerequisites & Local Tools

| Tool | Setup |
| --- | --- |
| Python | Install Python 3.13 for bootstrap. Setup provisions Python 3.13.18 and installs backend dependencies from `backend/uv.lock`. |
| Node.js & npm | Install Node.js 22 with npm. Setup installs frontend dependencies from `frontend/package-lock.json`. |
| Java | Install Java 17 or newer and make `java` available on `PATH`. |
| JADX 1.5.0 | Setup downloads this pinned release to `tools/` if missing. |
| Apktool 2.9.3 | Setup downloads this pinned release to `tools/` if missing. |
| Android Platform Tools (ADB) | Optional for device features. Set `AEGIS_ADB_PATH` if `adb` is not on `PATH`. |

Tool binaries and installed environments are excluded from Git.

## Quick Start

Optionally configure environment variables in a local `.env` file in the project root before starting.

**Windows (PowerShell):**
```powershell
.\setup-aegis.ps1
.\start-aegis.ps1

```

**Linux / macOS:**

```bash
bash setup-aegis.sh
bash start-aegis.sh

```

## Maintenance

* `.\clean-scan-files.ps1` — Clears generated scan artifacts.
* `.\reset-aegis.ps1` — Resets local runtime data.

## Repository Structure

```text
backend/        API server, analysis pipeline, persistence, and migrations
frontend/       Web application built with React, TypeScript, and Vite
scripts/        Setup, development, migration, and cleanup utilities
tools/          Local analysis tools directory (binaries excluded from Git)

```

## Team

* Muhammad Shahab Qamar
* Asim Khurshid

```

```