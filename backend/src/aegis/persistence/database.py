from aegis.persistence.results import write_results_file, write_bytes_file
"""
Aegis Droid Database Layer
SQLite-based persistent storage for scan history and findings.
"""
import sqlite3
from aegis.persistence.connections import connect as _connect
import json
import logging
import os
from aegis.artifacts.paths import runtime_paths
from datetime import datetime
from pathlib import Path
from aegis.intake.archive import validate_members; from aegis.intake.archive import copy_member

log = logging.getLogger("aegis.db")

try:
    from aegis.static.common import normalize_severity; from aegis.static.common import compute_severity_summary; from aegis.static.common import ALLOWED_SEVERITIES; from aegis.static.common import dedupe_findings
except Exception:
    ALLOWED_SEVERITIES = ("critical", "high", "medium", "low", "info")
    def normalize_severity(s):
        v = (str(s or "info")).strip().lower()
        return v if v in ALLOWED_SEVERITIES else "info"
    def compute_severity_summary(findings):
        out = {k: 0 for k in ALLOWED_SEVERITIES}
        for f in findings or []:
            out[normalize_severity(f.get("severity"))] += 1
        return out
    def dedupe_findings(findings):
        return findings or []

DATA_DIR = runtime_paths()["data"]
DB_PATH  = DATA_DIR / "aegis.db"
# Phase 11.99: full results JSON lives on disk, one dir per scan; the DB keeps
# metadata + a pointer (result_path). Reports written by the PDF/SARIF endpoints
# also land under the scan dir so a workspace export captures everything.
RESULTS_DIR = DATA_DIR / "scans"


def get_conn() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = _connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _scalar(v):
    """Coerce a value to something sqlite3 can bind. Lists/dicts are the reason
    persistence silently failed before: attack-chain findings carry `masvs` /
    `owasp` as lists, and a single unbindable value aborts the whole save_scan
    transaction (rolling back the scan row too). Lists → comma-joined; dicts →
    JSON; everything else passes through unchanged."""
    if v is None or isinstance(v, (str, int, float, bytes)):
        return v
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        try:
            return json.dumps(v)
        except Exception:
            return str(v)
    return str(v)


def _results_dir(scan_id: str) -> Path:
    if not isinstance(scan_id, str) or not scan_id or any(c in scan_id for c in ("/", "\\", "..", "\x00", ":")):
        raise ValueError("Invalid scan identity")
    path = RESULTS_DIR / scan_id
    if path.resolve().parent != RESULTS_DIR.resolve():
        raise ValueError("Invalid scan directory")
    return path


def _results_path(scan_id: str) -> Path:
    return _results_dir(scan_id) / "results.json"


def _stored_result_path(scan_id: str, legacy=None) -> Path | None:
    candidates = [_results_path(scan_id)]
    if legacy:
        old = Path(legacy)
        if (old.name == "results.json" and old.parent.name == scan_id
                and old.resolve().is_relative_to(DATA_DIR.resolve())):
            candidates.append(old)
    for path in candidates:
        try:
            content = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(content, dict) and content.get("scan_id") == scan_id:
                return path
        except (OSError, ValueError, UnicodeError):
            continue
    return None


def init_db():
    """Create or adopt the versioned schema without resetting saved data."""
    from .migrations import upgrade_database
    upgrade_database(DB_PATH)


def _write_results_file(scan_id: str, results: dict) -> str:
    """Persist the full results JSON to /data/scans/<scan_id>/results.json.
    Returns the path; raises on failure so an unsaved scan cannot complete."""
    try:
        return write_results_file(_results_path(scan_id), results)
    except Exception as e:
        log.warning(f"[{scan_id}] results.json write failed: {e}")
        raise


def _write_projection(conn, results: dict, result_path: str, *, occurrence_fallback=True):
    """Existing SQL projection, shared with legacy archive import; no JSON writes."""
    scan_id = results.get("scan_id")
    findings_list = results.get("findings") or []
    ss = compute_severity_summary(findings_list)
    info = results.get("app_info") or {}
    score = results.get("score") or {}
    from aegis.assessment.risk.trust_engine import applicable_score
    trust = results.get("trust_score") or {}
    conn.execute("""
        INSERT OR REPLACE INTO scans
        (scan_id, app_name, package, filename, platform, score, grade, risk,
         version, size_mb, sha256, framework, scan_time, created_at, completed_at,
         status, trust_score, findings_count, result_path, icon_data,
         s_critical, s_high, s_medium, s_low, s_info,
         secrets_count, trackers_count, results_json, owner, share_mode)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,
                COALESCE((SELECT created_at FROM scans WHERE scan_id=?), datetime('now')),
                datetime('now'),
                ?,?,?,?,?,?,?,?,?,?,?,?,NULL,
                COALESCE((SELECT owner FROM scans WHERE scan_id=?), ''),
                COALESCE((SELECT share_mode FROM scans WHERE scan_id=?), 'team'))
    """, tuple(_scalar(v) for v in (
        scan_id,
        results.get("app_name"),
        info.get("package"),
        results.get("filename"),
        results.get("platform"),
        score.get("score"),
        score.get("grade"),
        score.get("risk"),
        info.get("version_name") or info.get("version"),
        info.get("size_mb"),
        info.get("sha256"),
        (results.get("framework") or {}).get("type"),
        results.get("scan_time"),
        scan_id,                       # for the COALESCE created_at subquery
        "completed",
        applicable_score(trust),
        len(findings_list),
        result_path,
        (info.get("icon_data") or results.get("icon_data") or ""),
        ss.get("critical", 0),
        ss.get("high", 0),
        ss.get("medium", 0),
        ss.get("low", 0),
        ss.get("info", 0),
        len(results.get("secrets", [])),
        len(results.get("trackers", [])),
        scan_id, scan_id,
    )))

    # Findings rows (deduped) — _scalar() neutralizes list-typed fields.
    conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    for f in findings_list:
        conn.execute("""
            INSERT INTO findings
            (scan_id, title, severity, category, rule_id, source, cwe, masvs,
             owasp, file_path, line_number, snippet, confidence, exploitability,
             validation_status, description, recommendation,
             cve, cvss, kev, finding_key)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, tuple(_scalar(v) for v in (
            scan_id,
            f.get("title"),
            normalize_severity(f.get("severity")),
            f.get("category"),
            f.get("rule_id"),
            f.get("source"),
            f.get("cwe"),
            f.get("masvs"),
            f.get("owasp"),
            f.get("file_path") or (f.get("files", [None])[0] if f.get("files") else None),
            f.get("line") if f.get("line") is not None else f.get("line_number"),
            f.get("snippet") or f.get("code_context"),
            f.get("confidence"),
            f.get("exploitability"),
            f.get("validation_status", "detected"),
            f.get("description"),
            f.get("recommendation"),
            f.get("cve"),
            f.get("cvss"),
            1 if f.get("kev") else 0,
            f.get("finding_key") or (f.get("canonical_id") if occurrence_fallback else None),
        )))


def save_scan(results: dict):
    """Persist a completed scan: full results JSON to disk, metadata to SQLite.

    The DB row is metadata-only (results_json is NULL); the full blob lives at
    result_path on disk. Findings rows are also written (deduped) for fast
    queries + the compare engine. All bound values are coerced via _scalar so a
    list-typed field (e.g. attack-chain masvs/owasp) can never abort the save.
    Persistence errors propagate to the worker and workspace import caller."""
    result_attempted = sql_committed = False
    previous = None
    scan_id = results.get("scan_id")
    try:
        init_db()
        scan_id = results.get("scan_id")
        # Normalize severity on every finding, then recompute the authoritative
        # severity_summary so DB counts, severity_summary, and findings agree.
        findings_list = results.get("findings") or []
        for f in findings_list:
            f["severity"] = normalize_severity(f.get("severity"))
        pre_dedup = len(findings_list)
        findings_list = dedupe_findings(findings_list)
        dropped = pre_dedup - len(findings_list)
        if dropped:
            log.info(f"[{scan_id}] dedupe: collapsed {dropped} duplicate finding(s)")
        results["findings"] = findings_list
        # Respect persistent suppressions (lazy import avoids a circular dep:
        # collaboration imports database). Suppressed findings are moved out of
        # results['findings'] into results['suppressed_findings'] so severity
        # counts, DB rows, exports and the UI all see only the active set.
        try:
            from aegis.scans.collaboration import apply_suppressions
            apply_suppressions(results)
            findings_list = results.get("findings") or []
        except Exception as _e:
            log.debug(f"[{scan_id}] apply_suppressions skipped: {_e}")
        # Phase 1.15: first live exercise of the canonical finding model. This
        # runs CanonicalFinding over the final active finding set on every scan
        # (both platforms) to prove representability and surface data-quality
        # warnings. It is read-only: no finding value changes and nothing is
        # spliced into serialized output — log line only — so it cannot regress
        # behavior. Guarded like every other optional step.
        try:
            from aegis.assessment.findings import pipeline as finding_pipeline
            finding_pipeline.log_canonical_diagnostics(
                findings_list, platform=str(results.get("platform") or "unknown"),
            )
        except Exception as _e:
            log.debug(f"[{scan_id}] canonical diagnostics skipped: {_e}")
        ss = compute_severity_summary(findings_list)
        results["severity_summary"] = ss

        # 1) Full results JSON → disk (metadata-only stays in the DB).
        path = _results_path(scan_id)
        previous = path.read_bytes() if path.exists() else None
        result_attempted = True
        result_path = _write_results_file(scan_id, results)

        # 2) Metadata → DB. Every value passes through _scalar().
        with get_conn() as conn:
            _write_projection(conn, results, result_path)
        sql_committed = True
    except Exception:
        if result_attempted and not sql_committed:
            try:
                if previous is None:
                    _results_path(scan_id).unlink(missing_ok=True)
                else:
                    write_bytes_file(_results_path(scan_id), previous)
            except Exception:
                log.exception("Result rollback failed; manual recovery is required")
        log.exception("save_scan failed")
        raise


_HISTORY_COLS = """scan_id, app_name, package, filename, platform,
                   score, grade, risk, version, scan_time, created_at, completed_at,
                   status, trust_score, findings_count, result_path, icon_data,
                   s_critical, s_high, s_medium, s_low, s_info,
                   secrets_count, trackers_count, framework"""

_SORT_COLUMNS = {
    "created_at": "created_at", "date": "created_at", "app_name": "app_name",
    "app": "app_name", "score": "score", "risk": "score",
    "trust": "trust_score", "findings": "findings_count",
}


def get_scan_history(limit: int = 20, offset: int = 0, search: str = "",
                     sort: str = "created_at", order: str = "desc", user: dict | None = None) -> dict:
    """Return scan history (metadata only) with search / sort / pagination.

    Returns {"items": [...], "total": n}. icon_data comes from its own column
    (no results_json read), so listing is cheap and survives the on-disk move."""
    try:
        init_db()
        sort_col = _SORT_COLUMNS.get((sort or "created_at").lower(), "created_at")
        direction = "ASC" if (order or "desc").lower() == "asc" else "DESC"
        where, params = "", []
        if search:
            where = ("WHERE app_name LIKE ? OR package LIKE ? OR filename LIKE ? "
                     "OR scan_id LIKE ?")
            like = f"%{search}%"
            params = [like, like, like, like]
        if user is not None and user.get("role") not in ("admin", "manager"):
            predicate = "(COALESCE(share_mode, 'team') != 'private' OR owner = ?)"
            where = ("WHERE (" + where[6:] + ") AND " + predicate) if where else "WHERE " + predicate
            params.append(user.get("username", ""))
        with get_conn() as conn:
            total = conn.execute(f"SELECT COUNT(*) c FROM scans {where}", params).fetchone()["c"]
            rows = conn.execute(
                f"SELECT {_HISTORY_COLS} FROM scans {where} "
                f"ORDER BY {sort_col} {direction} LIMIT ? OFFSET ?",
                params + [int(limit), int(offset)],
            ).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                item["icon_data"] = item.get("icon_data") or ""
                from aegis.artifacts.storage import artifacts_available
                item["source_available"] = artifacts_available(item["scan_id"])
                items.append(item)
            return {"items": items, "total": total}
    except Exception as e:
        print(f"[DB] get_scan_history error: {e}")
        return {"items": [], "total": 0}


def get_scan_results(scan_id: str) -> dict | None:
    """Read validated local results, with a bounded legacy-file/inline fallback."""
    try:
        init_db()
        with get_conn() as conn:
            row = conn.execute("SELECT result_path,results_json FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
        path = _stored_result_path(scan_id, row["result_path"] if row else None)
        if path:
            return json.loads(path.read_text(encoding="utf-8"))
        if row and row["results_json"]:
            content = json.loads(row["results_json"])
            if isinstance(content, dict) and content.get("scan_id") == scan_id:
                return content
    except (OSError, ValueError, sqlite3.Error) as error:
        log.warning("[%s] saved result unavailable: %s", scan_id, error)
    return None


def get_scan_findings(scan_id: str, severity: str = None) -> list:
    """Return findings for a scan, optionally filtered by severity."""
    try:
        init_db()
        with get_conn() as conn:
            if severity:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE scan_id = ? AND severity = ? ORDER BY id",
                    (scan_id, normalize_severity(severity))
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE scan_id = ? ORDER BY id",
                    (scan_id,)
                ).fetchall()
            return [dict(r) for r in rows]
    except Exception as e:
        print(f"[DB] get_scan_findings error: {e}")
        return []


def get_triage(scan_id: str) -> dict:
    """Return all triage entries for a scan as {finding_key: {state, note, triaged_by, updated_at}}."""
    try:
        init_db()
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT finding_key, state, note, triaged_by, updated_at FROM triage WHERE scan_id = ?",
                (scan_id,)
            ).fetchall()
            return {r["finding_key"]: dict(r) for r in rows}
    except Exception as e:
        print(f"[DB] get_triage error: {e}")
        return {}


def set_triage(scan_id: str, finding_key: str, state: str,
               note: str = "", triaged_by: str = "") -> dict:
    """Upsert a triage entry. Deletes the row when state is 'open'."""
    try:
        init_db()
        with get_conn() as conn:
            if not state or state == "open":
                conn.execute(
                    "DELETE FROM triage WHERE scan_id = ? AND finding_key = ?",
                    (scan_id, finding_key)
                )
            else:
                conn.execute("""
                    INSERT INTO triage (scan_id, finding_key, state, note, triaged_by, updated_at)
                    VALUES (?, ?, ?, ?, ?, datetime('now'))
                    ON CONFLICT(scan_id, finding_key)
                    DO UPDATE SET state      = excluded.state,
                                  note       = excluded.note,
                                  triaged_by = excluded.triaged_by,
                                  updated_at = excluded.updated_at
                """, (scan_id, finding_key, state, note or "", triaged_by or ""))
            conn.commit()
        return {"scan_id": scan_id, "finding_key": finding_key,
                "state": state or "open", "note": note or "", "triaged_by": triaged_by or ""}
    except Exception as e:
        print(f"[DB] set_triage error: {e}")
        return {"error": str(e)}


def get_scan_notes(scan_id: str) -> list[dict]:
    """Return all analyst notes for a scan, newest first."""
    try:
        init_db()
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT id, scan_id, note, author, created_at, updated_at "
                "FROM scan_notes WHERE scan_id = ? ORDER BY id DESC",
                (scan_id,),
            ).fetchall()
            return [dict(r) for r in rows]
    except Exception as e:
        print(f"[DB] get_scan_notes error: {e}")
        return []


def add_scan_note(scan_id: str, note: str, author: str = "") -> dict:
    """Append an analyst note to a scan."""
    try:
        init_db()
        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO scan_notes (scan_id, note, author) VALUES (?, ?, ?)",
                (scan_id, note.strip(), author or ""),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id, scan_id, note, author, created_at, updated_at FROM scan_notes WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row) if row else {}
    except Exception as e:
        print(f"[DB] add_scan_note error: {e}")
        return {"error": str(e)}


def update_scan_note(note_id: int, note: str) -> dict | None:
    """Edit an existing scan note."""
    try:
        init_db()
        with get_conn() as conn:
            conn.execute(
                "UPDATE scan_notes SET note = ?, updated_at = datetime('now') WHERE id = ?",
                (note.strip(), note_id),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id, scan_id, note, author, created_at, updated_at FROM scan_notes WHERE id = ?",
                (note_id,),
            ).fetchone()
            return dict(row) if row else None
    except Exception as e:
        print(f"[DB] update_scan_note error: {e}")
        return None


def delete_scan_note(note_id: int) -> bool:
    """Delete a scan note."""
    try:
        init_db()
        with get_conn() as conn:
            conn.execute("DELETE FROM scan_notes WHERE id = ?", (note_id,))
            conn.commit()
        return True
    except Exception as e:
        print(f"[DB] delete_scan_note error: {e}")
        return False


def delete_scan(scan_id: str) -> bool:
    """Delete a scan: DB rows (scan, findings, triage, notes, AI cache) and its
    on-disk results/reports directory."""
    try:
        if _results_dir(scan_id).resolve().parent != RESULTS_DIR.resolve():
            raise ValueError("Invalid scan directory")
        init_db()
        with get_conn() as conn:
            conn.execute("DELETE FROM ai_messages WHERE chat_id IN (SELECT chat_id FROM ai_conversations WHERE scan_id=?)", (scan_id,))
            conn.execute("DELETE FROM ai_conversations WHERE scan_id=?", (scan_id,))
            conn.execute("DELETE FROM scan_notes WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM triage     WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM findings   WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM scans      WHERE scan_id = ?", (scan_id,))
            conn.commit()
        # Remove the on-disk results/report dir.
        import shutil
        d = _results_dir(scan_id)
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
        from aegis.artifacts.storage import cleanup_scan
        cleanup_scan(scan_id)
        return True
    except Exception as e:
        print(f"[DB] delete_scan error: {e}")
        return False


# ─── Phase 11.99: startup restore, cleanup, export/import ────────────────────
def restore_scans_on_startup() -> dict:
    """Verify each persisted scan still has its results.json. Missing files are
    marked status='BROKEN' (kept in the list, never crash). Returns a summary."""
    summary = {"total": 0, "ok": 0, "broken": 0, "broken_ids": []}
    try:
        init_db()
        with get_conn() as conn:
            rows = conn.execute("SELECT scan_id, result_path, results_json, status FROM scans").fetchall()
            summary["total"] = len(rows)
            for row in rows:
                sid = row["scan_id"]
                path = _stored_result_path(sid, row["result_path"])
                inline = None
                if not path and row["results_json"]:
                    try:
                        inline = json.loads(row["results_json"])
                    except (ValueError, TypeError):
                        pass
                if path or (isinstance(inline, dict) and inline.get("scan_id") == sid):
                    summary["ok"] += 1
                    if path and str(path) != row["result_path"]:
                        conn.execute("UPDATE scans SET result_path=? WHERE scan_id=?", (str(path), sid))
                    # Heal a previously-broken row whose file came back.
                    if row["status"] == "BROKEN":
                        conn.execute("UPDATE scans SET status='completed' WHERE scan_id=?", (sid,))
                else:
                    summary["broken"] += 1
                    summary["broken_ids"].append(sid)
                    conn.execute("UPDATE scans SET status='BROKEN' WHERE scan_id=?", (sid,))
            conn.commit()
    except Exception as e:
        print(f"[DB] restore_scans_on_startup error: {e}")
    return summary


def cleanup_workspace(active_ids: set | None = None) -> dict:
    """Remove orphaned result directories (no DB row) and broken DB records
    (status BROKEN with a missing file). Never touches active scans."""
    active_ids = active_ids or set()
    report = {"orphan_dirs_removed": [], "broken_records_removed": []}
    try:
        init_db()
        import shutil
        with get_conn() as conn:
            db_ids = {r["scan_id"] for r in conn.execute("SELECT scan_id FROM scans").fetchall()}
            # Orphaned dirs on disk with no DB row and not currently active.
            if RESULTS_DIR.exists():
                for child in RESULTS_DIR.iterdir():
                    if not child.is_dir():
                        continue
                    sid = child.name
                    if sid in db_ids or sid in active_ids:
                        continue
                    shutil.rmtree(child, ignore_errors=True)
                    report["orphan_dirs_removed"].append(sid)
            # Broken DB records whose file is still missing and aren't active.
            broken = conn.execute("SELECT scan_id, result_path, results_json FROM scans WHERE status='BROKEN'").fetchall()
            for row in broken:
                sid = row["scan_id"]
                if sid in active_ids:
                    continue
                path = _stored_result_path(sid, row["result_path"])
                inline = None
                try:
                    inline = json.loads(row["results_json"]) if row["results_json"] else None
                except (TypeError, ValueError):
                    pass
                inline_valid = isinstance(inline, dict) and inline.get("scan_id") == sid
                if not path and not inline_valid and not _results_path(sid).exists():
                    conn.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
                    conn.execute("DELETE FROM triage   WHERE scan_id=?", (sid,))
                    conn.execute("DELETE FROM scan_notes WHERE scan_id=?", (sid,))
                    conn.execute("DELETE FROM scans    WHERE scan_id=?", (sid,))
                    report["broken_records_removed"].append(sid)
            conn.commit()
    except Exception as e:
        print(f"[DB] cleanup_workspace error: {e}")
    return report


def export_workspace(out_path: str, reports_dir: str | None = None) -> str:
    """Version 2 analysis-workspace backup, including analyst state and privacy."""
    from .workspace import export_workspace as export
    return export(out_path, reports_dir)


# ─── Phase 11.98: Ask-AI conversation persistence ───────────────────────────
def create_conversation(scan_id: str, title: str = "New conversation",
                        provider: str = "", model: str = "", chat_id: str | None = None) -> dict:
    import uuid
    cid = chat_id or str(uuid.uuid4())
    try:
        init_db()
        with get_conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO ai_conversations (chat_id, scan_id, title, provider, model) "
                "VALUES (?,?,?,?,?)", (cid, scan_id, title, provider or "", model or ""))
            conn.commit()
    except Exception as e:
        print(f"[DB] create_conversation error: {e}")
    return {"chat_id": cid, "scan_id": scan_id, "title": title, "provider": provider, "model": model}


def list_conversations(scan_id: str) -> list[dict]:
    try:
        init_db()
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM ai_messages m WHERE m.chat_id=c.chat_id) AS message_count "
                "FROM ai_conversations c WHERE scan_id=? ORDER BY updated_at DESC", (scan_id,)).fetchall()
            return [dict(r) for r in rows]
    except Exception as e:
        print(f"[DB] list_conversations error: {e}")
        return []


def get_conversation(chat_id: str) -> dict | None:
    try:
        init_db()
        with get_conn() as conn:
            convo = conn.execute("SELECT * FROM ai_conversations WHERE chat_id=?", (chat_id,)).fetchone()
            if not convo:
                return None
            msgs = conn.execute(
                "SELECT id, role, content, meta, created_at FROM ai_messages WHERE chat_id=? ORDER BY id",
                (chat_id,)).fetchall()
            out = dict(convo)
            out["messages"] = []
            for m in msgs:
                md = dict(m)
                try:
                    md["meta"] = json.loads(md["meta"]) if md.get("meta") else {}
                except Exception:
                    md["meta"] = {}
                out["messages"].append(md)
            return out
    except Exception as e:
        print(f"[DB] get_conversation error: {e}")
        return None


def add_message(chat_id: str, role: str, content: str, meta: dict | None = None) -> dict:
    try:
        init_db()
        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO ai_messages (chat_id, role, content, meta) VALUES (?,?,?,?)",
                (chat_id, role, content or "", json.dumps(meta or {})))
            conn.execute("UPDATE ai_conversations SET updated_at=datetime('now') WHERE chat_id=?", (chat_id,))
            conn.commit()
            return {"id": cur.lastrowid, "chat_id": chat_id, "role": role, "content": content, "meta": meta or {}}
    except Exception as e:
        print(f"[DB] add_message error: {e}")
        return {"error": str(e)}


def rename_conversation(chat_id: str, title: str) -> bool:
    try:
        init_db()
        with get_conn() as conn:
            conn.execute("UPDATE ai_conversations SET title=?, updated_at=datetime('now') WHERE chat_id=?",
                         (title.strip() or "Untitled", chat_id))
            conn.commit()
        return True
    except Exception as e:
        print(f"[DB] rename_conversation error: {e}")
        return False


def delete_conversation(chat_id: str) -> bool:
    try:
        init_db()
        with get_conn() as conn:
            conn.execute("DELETE FROM ai_messages WHERE chat_id=?", (chat_id,))
            conn.execute("DELETE FROM ai_conversations WHERE chat_id=?", (chat_id,))
            conn.commit()
        return True
    except Exception as e:
        print(f"[DB] delete_conversation error: {e}")
        return False


def import_workspace(zip_path: str) -> dict:
    """Restore validated v1/v2 archives without rewriting saved result JSON."""
    from .workspace import import_workspace as restore
    return restore(zip_path)


def compare_scans(scan_id_a: str, scan_id_b: str) -> dict:
    """Diff two persisted scans (A=baseline, B=current): added / removed findings,
    severity changes, trust-score delta, and attack-chain changes. Read-only —
    never mutates findings or chains."""
    try:
        from aegis.assessment.findings.normalization import finding_key
        res_a, res_b = get_scan_results(scan_id_a), get_scan_results(scan_id_b)

        def grouped(result, scan_id):
            findings = result.get("findings", []) if result is not None else get_scan_findings(scan_id)
            groups = {}
            for finding in findings or []:
                key = finding.get("finding_key") or finding.get("canonical_id") or finding_key(finding)
                groups.setdefault(key, []).append(finding)
            return groups

        def anchor(finding):
            detected = finding.get("detected_location") or {}
            line = detected.get("line")
            if line is None:
                line = finding.get("line") if finding.get("line") is not None else finding.get("line_number")
            return (detected.get("file_path") or finding.get("file_path") or finding.get("file") or "",
                    line, " ".join((detected.get("snippet") or finding.get("snippet") or "").split()))

        findings_a, findings_b = grouped(res_a, scan_id_a), grouped(res_b, scan_id_b)
        added, removed, common = [], [], []
        severity_changes = []
        for key in sorted(findings_a.keys() | findings_b.keys()):
            left, right = list(findings_a.get(key, [])), list(findings_b.get(key, []))
            # Historical keys may collide: preserve multiplicity without relabeling saved analyst state.
            for mode in ("anchor_severity", "anchor", "severity", "remaining"):
                unmatched = []
                for old in left:
                    match = next((i for i, new in enumerate(right)
                                  if (mode not in ("anchor_severity", "anchor") or anchor(old) == anchor(new))
                                  and (mode not in ("anchor_severity", "severity")
                                       or normalize_severity(old.get("severity")) == normalize_severity(new.get("severity")))), None)
                    if match is None:
                        unmatched.append(old)
                        continue
                    new = right.pop(match)
                    common.append(new)
                    sa, sb = normalize_severity(old.get("severity")), normalize_severity(new.get("severity"))
                    if sa != sb:
                        severity_changes.append({"key": key, "title": new.get("title"), "from": sa, "to": sb})
                left = unmatched
            removed.extend(left)
            added.extend(right)

        # Trust + attack-chain deltas from the on-disk results (best-effort).
        res_a, res_b = res_a or {}, res_b or {}
        from aegis.assessment.risk.trust_engine import applicable_score
        ta = applicable_score(res_a.get("trust_score"))
        tb = applicable_score(res_b.get("trust_score"))
        def _chain_titles(res):
            qs = res.get("quick_summary") or {}
            titles = {c.get("title") for c in (qs.get("attack_chain") or []) if isinstance(c, dict) and c.get("title")}
            titles |= {f.get("title") for f in (res.get("findings") or []) if f.get("is_attack_chain") and f.get("title")}
            return titles
        chains_a, chains_b = _chain_titles(res_a), _chain_titles(res_b)

        return {
            # legacy keys kept for any existing callers
            "new": added, "fixed": removed, "common": common,
            # Phase 11.99 explicit naming
            "added": added, "removed": removed,
            "severity_changes": severity_changes,
            "trust": {"a": ta, "b": tb,
                      "delta": (tb - ta) if isinstance(ta, (int, float)) and isinstance(tb, (int, float)) else None},
            "attack_chains": {
                "added":   sorted(chains_b - chains_a),
                "removed": sorted(chains_a - chains_b),
                "a_count": len(chains_a), "b_count": len(chains_b),
            },
            "summary": {
                "new_count": len(added), "added_count": len(added),
                "fixed_count": len(removed), "removed_count": len(removed),
                "unchanged": len(common),
                "severity_changed": len(severity_changes),
            },
        }
    except Exception as e:
        print(f"[DB] compare_scans error: {e}")
        return {"new": [], "fixed": [], "added": [], "removed": [], "common": [],
                "severity_changes": [], "trust": {}, "attack_chains": {}, "summary": {}}


