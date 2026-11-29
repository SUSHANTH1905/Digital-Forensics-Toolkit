"""
webapp/backend/app.py
Advanced web API for the Digital Forensics Toolkit.

  UI (SPA, ../frontend) -> this API -> Collectors -> Integrity (hash chain) ->
  Database -> Detection engine (ATT&CK) -> Correlation -> AI summary -> PDF

What's new compared with the first prototype
  * Authentication (signed tokens) + roles: admin / analyst / viewer
  * Background collection jobs with live progress
  * Immutable evidence versions, diffing between collections
  * Tamper-evident (hash-chained) chain-of-custody + one-click integrity verification
  * MITRE ATT&CK detection engine, risk score, attack narrative
  * Case-specific IOC matching, analyst annotations, case status/priority/tags
  * Evidence file upload (hashed on arrival, .evtx parsed offline)
  * Demo case generator so the whole app can be explored on any OS
  * Timeline filtering, CSV/JSON export, PDF report

Run:
    pip install -r requirements-backend.txt
    uvicorn app:app --port 8000
then open http://localhost:8000
"""

import csv
import hashlib
import io
import os
import secrets
import sys
import tempfile
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.path.insert(0, os.path.dirname(__file__))

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

import database as db
import intel
import security
from demo_data import build_demo_evidence

from system_info import get_system_info
from browser_history import get_browser_history
from usb_history import get_usb_history
from event_logs import get_event_logs
from recycle_bin import get_recycle_bin_items
from recent_files import get_recent_files
from network_connections import get_network_connections
from installed_programs import get_installed_programs
from prefetch import get_prefetch_files
from scheduled_tasks import get_scheduled_tasks
from dns_cache import get_dns_cache
from autoruns import get_autorun_entries
from process_list import get_running_processes
from analysis import build_timeline, flag_suspicious
from correlation import find_correlations
from ai_summary import (
    analyze_command_snippet,
    answer_investigation_question,
    build_summary_bundle,
    configure_ai,
    generate_summary,
    get_ai_status,
)
from report_generator import generate_report
from powershell_history import get_powershell_history
from file_carver import run_file_recovery
from lnk_parser import get_lnk_artifacts
from yara_scanner import scan_directory

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "reports"))
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
MAX_UPLOAD_BYTES = 200 * 1024 * 1024

# key -> (label, collector, category)
COLLECTORS = {
    "system-info": ("System information", get_system_info, "Host"),
    "running-processes": ("Running processes", get_running_processes, "Live state"),
    "network-connections": ("Network connections", get_network_connections, "Live state"),
    "dns-cache": ("DNS cache", get_dns_cache, "Live state"),
    "event-logs": ("Windows event logs", get_event_logs, "Logs"),
    "browser-history": ("Browser history", get_browser_history, "User activity"),
    "recent-files": ("Recently opened files", get_recent_files, "User activity"),
    "recycle-bin": ("Recycle Bin", get_recycle_bin_items, "User activity"),
    "usb-history": ("USB device history", get_usb_history, "Devices"),
    "installed-programs": ("Installed programs", get_installed_programs, "Persistence & execution"),
    "prefetch": ("Prefetch (execution)", get_prefetch_files, "Persistence & execution"),
    "scheduled-tasks": ("Scheduled tasks", get_scheduled_tasks, "Persistence & execution"),
    "autoruns": ("Startup / autoruns", get_autorun_entries, "Persistence & execution"),
    "powershell-history": ("PowerShell command history", get_powershell_history, "User activity"),
    "file-carver": ("Forensic file recovery & carver", run_file_recovery, "File recovery"),
    "lnk-files": ("Shortcut (.LNK) forensics", get_lnk_artifacts, "Execution & access"),
    "threat-scanner": ("Threat signature & YARA scan", lambda: scan_directory(os.path.join(tempfile.gettempdir())), "Threat intel"),
}
ARTIFACT_LABELS = {k: v[0] for k, v in COLLECTORS.items()}
ARTIFACT_LABELS.update({"file-hash": "Hashed file", "uploaded-files": "Uploaded evidence files"})

JOBS = {}
JOBS_LOCK = threading.Lock()
LOGIN_FAILURES = {}  # (username) -> (count, first_fail_ts)


@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if db.count_users() == 0:
        pw = os.environ.get("DFT_ADMIN_PASSWORD") or secrets.token_urlsafe(9)
        db.create_user("admin", security.hash_password(pw), "admin")
        print("\n" + "=" * 62)
        print("  First run: created user 'admin'")
        print(f"  Password : {pw}")
        print("  (set DFT_ADMIN_PASSWORD to choose your own; change it in Users)")
        print("=" * 62 + "\n")
    yield


app = FastAPI(title="Digital Forensics Toolkit API", version="2.0.0",
              description="Case management, evidence integrity, ATT&CK detection and reporting.",
              lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
    if request.url.path.startswith("/docs") or request.url.path.startswith("/redoc") or request.url.path.startswith("/openapi"):
        if "Content-Security-Policy" in resp.headers:
            del resp.headers["Content-Security-Policy"]  # Swagger UI loads assets from a CDN
    return resp


# ------------------------------------------------------------------ auth plumbing

def current_user(request: Request):
    header = request.headers.get("authorization", "")
    token = header[7:] if header.lower().startswith("bearer ") else None
    data = security.parse_token(token) if token else None
    if not data:
        raise HTTPException(401, "Not authenticated or session expired")
    return {"id": data["uid"], "username": data["sub"], "role": data["role"]}


def require(role):
    def dep(user=Depends(current_user)):
        if not security.role_at_least(user["role"], role):
            raise HTTPException(403, f"Requires {role} role")
        return user
    return dep


def case_or_404(case_id):
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case


class LoginRequest(BaseModel):
    username: str
    password: str


class NewUser(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    role: str = "analyst"


class NewCase(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    notes: str = ""
    priority: str = "medium"
    tags: str = ""


class CaseUpdate(BaseModel):
    name: Optional[str] = None
    notes: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    tags: Optional[str] = None


class CollectRequest(BaseModel):
    artifacts: Optional[List[str]] = None  # None = everything


class IocIn(BaseModel):
    kind: str = Field(pattern=r"^(ip|domain|filename|hash|string)$")
    value: str = Field(min_length=2, max_length=300)
    note: str = ""


class AnnotationIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)
    ref_type: str = "case"
    ref_key: str = ""


class AiConfigIn(BaseModel):
    provider: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    redact: Optional[bool] = None


class AiAskIn(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: Optional[List[dict]] = None


class AiDecodeIn(BaseModel):
    snippet: str = Field(min_length=1, max_length=8000)


# ------------------------------------------------------------------ auth routes

@app.post("/api/auth/login")
def login(req: LoginRequest):
    key, t = req.username.lower(), time.time()
    count, first = LOGIN_FAILURES.get(key, (0, t))
    if t - first > 60:
        count, first = 0, t
    if count >= 5:
        raise HTTPException(429, "Too many failed attempts - wait a minute")
    user = db.get_user(req.username)
    if not user or not security.verify_password(req.password, user["pw_hash"]):
        LOGIN_FAILURES[key] = (count + 1, first)
        raise HTTPException(401, "Invalid username or password")
    LOGIN_FAILURES.pop(key, None)
    token = security.make_token(user["id"], user["username"], user["role"])
    return {"token": token, "user": {"username": user["username"], "role": user["role"]}}


@app.post("/api/auth/register")
def register(req: NewUser):
    """Allows public self-registration. New users are always assigned the standard 'analyst' role.
    Admin roles can only be granted by an authenticated administrator."""
    if db.get_user(req.username):
        raise HTTPException(400, "Username already exists")
    pw_hash = security.hash_password(req.password)
    role = "analyst"  # Enforce non-admin role on public registration
    uid = db.create_user(req.username, pw_hash, role)
    token = security.make_token(uid, req.username, role)
    return {"token": token, "user": {"username": req.username, "role": role}}


@app.get("/api/auth/me")
def me(user=Depends(current_user)):
    return user


@app.get("/api/users")
def users(_=Depends(require("admin"))):
    return db.list_users()


@app.post("/api/users")
def add_user(req: NewUser, _=Depends(require("admin"))):
    if req.role not in security.ROLES:
        raise HTTPException(400, f"role must be one of {list(security.ROLES)}")
    if db.get_user(req.username):
        raise HTTPException(409, "Username already exists")
    uid = db.create_user(req.username, security.hash_password(req.password), req.role)
    return {"id": uid, "username": req.username, "role": req.role}


# ------------------------------------------------------------------ meta

@app.get("/api/health")
def health():
    ai_st = get_ai_status()
    return {
        "status": "ok",
        "windows": sys.platform == "win32",
        "ai": ai_st["llm_available"] or ai_st["offline_ml_available"],
        "ai_status": ai_st,
    }


@app.get("/api/ai/status")
def ai_status(_=Depends(current_user)):
    return get_ai_status()


@app.post("/api/ai/config")
def ai_config(req: AiConfigIn, _=Depends(require("analyst"))):
    try:
        return configure_ai(**req.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/artifacts")
def artifact_catalog(_=Depends(current_user)):
    return [{"key": k, "label": v[0], "category": v[2]} for k, v in COLLECTORS.items()]


# ------------------------------------------------------------------ cases

@app.get("/api/cases")
def list_cases(_=Depends(current_user)):
    return db.list_cases()


@app.post("/api/cases")
def create_case(req: NewCase, user=Depends(require("analyst"))):
    cid = db.create_case(req.name, req.notes, req.priority, req.tags, user["username"])
    return db.get_case(cid)


@app.post("/api/cases/demo")
def create_demo_case(user=Depends(require("analyst"))):
    """Creates a case pre-loaded with a realistic synthetic insider-theft scenario."""
    cid = db.create_case("DEMO - After-hours data exfiltration (FIN-WS-042)",
                         "Synthetic scenario for exploring the toolkit. Not real evidence.",
                         "high", "demo,insider-threat", user["username"], is_demo=True)
    for key, data in build_demo_evidence().items():
        db.store_evidence(cid, key, data, operator=user["username"])
    db.add_ioc(cid, "ip", "203.0.113.77", "Known C2 (demo threat-intel feed)", user["username"])
    return db.get_case(cid)


@app.get("/api/cases/{case_id}")
def get_case(case_id: int, _=Depends(current_user)):
    return case_or_404(case_id)


@app.patch("/api/cases/{case_id}")
def patch_case(case_id: int, req: CaseUpdate, user=Depends(require("analyst"))):
    case_or_404(case_id)
    if req.status and req.status not in ("open", "in-review", "closed"):
        raise HTTPException(400, "status must be open, in-review or closed")
    if req.priority and req.priority not in ("low", "medium", "high", "critical"):
        raise HTTPException(400, "invalid priority")
    db.update_case(case_id, **req.model_dump())
    db.append_custody(case_id, "case_updated", ",".join(k for k, v in req.model_dump().items() if v is not None), operator=user["username"])
    return db.get_case(case_id)


@app.delete("/api/cases/{case_id}")
def delete_case_endpoint(case_id: int, _=Depends(require("analyst"))):
    """Permanently deletes a case and all associated evidence."""
    case_or_404(case_id)
    db.delete_case(case_id)
    return {"deleted": case_id}


@app.get("/api/admin/database/download")
@app.get("/api/database/download")
def download_database(_=Depends(require("admin"))):
    """Admin-only: Downloads the full SQLite toolkit database file."""
    if not os.path.isfile(db.DB_PATH):
        raise HTTPException(404, "Database file not found")
    return FileResponse(db.DB_PATH, media_type="application/x-sqlite3", filename="toolkit.db")


# ------------------------------------------------------------------ Admin Dashboard & Database Management

@app.get("/api/admin/database/overview")
def admin_database_overview(_=Depends(require("admin"))):
    """Admin-only: Overview of database storage, SQLite integrity, and table metrics."""
    return db.get_database_stats()


@app.get("/api/admin/database/tables/{table_name}")
def admin_table_records(table_name: str, limit: int = 50, offset: int = 0, q: str = "", _=Depends(require("admin"))):
    """Admin-only: Paginated and sanitized view of raw database records with search."""
    try:
        return db.get_table_records(table_name=table_name, limit=limit, offset=offset, search=q)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/admin/database/tables/{table_name}/{record_id}")
def admin_delete_record(table_name: str, record_id: int, user=Depends(require("admin"))):
    """Admin-only: Permanently delete a record from a database table."""
    try:
        db.delete_record(table_name, record_id)
        return {"deleted": True, "table": table_name, "id": record_id, "deleted_by": user["username"]}
    except ValueError as e:
        raise HTTPException(400, str(e))


class RecordUpdate(BaseModel):
    updates: dict


@app.patch("/api/admin/database/tables/{table_name}/{record_id}")
def admin_update_record(table_name: str, record_id: int, req: RecordUpdate, user=Depends(require("admin"))):
    """Admin-only: Safely update permitted columns in a database table."""
    try:
        db.update_record(table_name, record_id, req.updates)
        return {"updated": True, "table": table_name, "id": record_id, "updated_by": user["username"]}
    except ValueError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ collection (background jobs)

def _run_job(job_id, case_id, keys, operator):
    job = JOBS[job_id]
    job["start_time"] = time.time()
    for key in keys:
        label = ARTIFACT_LABELS.get(key, key)
        job["current"] = label
        job["current_key"] = key
        for s in job.get("steps", []):
            if s["key"] == key:
                s["status"] = "running"
                s["detail"] = "Querying live system artifact..."
                break
        now_str = time.strftime("%H:%M:%S")
        job.setdefault("logs", []).append({
            "time": now_str,
            "level": "info",
            "step": label,
            "message": f"Starting collection: {label}..."
        })

        t0 = time.time()
        try:
            data = COLLECTORS[key][1]()
            sha = db.store_evidence(case_id, key, data, operator=operator)
            count = len(data) if isinstance(data, (list, dict)) else None
            dur = round(time.time() - t0, 2)
            job["results"][key] = {"ok": True, "sha256": sha, "count": count, "seconds": dur}
            for s in job.get("steps", []):
                if s["key"] == key:
                    s["status"] = "completed"
                    s["count"] = count
                    s["seconds"] = dur
                    s["sha256"] = sha
                    s["detail"] = f"{count if count is not None else 'Data'} items captured in {dur}s"
                    break
            now_str = time.strftime("%H:%M:%S")
            job["logs"].append({
                "time": now_str,
                "level": "success",
                "step": label,
                "message": f"Collected {label}: {count if count is not None else 'OK'} items ({dur}s, SHA-256: {sha[:12]}...)"
            })
        except Exception as exc:  # collector failures must never kill the whole job
            dur = round(time.time() - t0, 2)
            err_msg = f"{type(exc).__name__}: {exc}"[:200]
            job["results"][key] = {"ok": False, "error": err_msg}
            for s in job.get("steps", []):
                if s["key"] == key:
                    s["status"] = "failed"
                    s["error"] = err_msg
                    s["seconds"] = dur
                    s["detail"] = err_msg
                    break
            now_str = time.strftime("%H:%M:%S")
            job["logs"].append({
                "time": now_str,
                "level": "warning",
                "step": label,
                "message": f"{label} note: {err_msg}"
            })
        job["done"] += 1
        job["elapsed_seconds"] = round(time.time() - job["start_time"], 1)

    job["status"] = "finished"
    job["current"] = ""
    job["current_key"] = ""
    dur_total = round(time.time() - job["start_time"], 2)
    job["total_duration"] = dur_total
    now_str = time.strftime("%H:%M:%S")
    job["logs"].append({
        "time": now_str,
        "level": "finished",
        "step": "Job",
        "message": f"Finished: {job['done']}/{job['total']} artifacts processed in {dur_total}s."
    })


@app.post("/api/cases/{case_id}/collect")
def start_collection(case_id: int, req: CollectRequest, user=Depends(require("analyst"))):
    case_or_404(case_id)
    keys = req.artifacts or list(COLLECTORS)
    bad = [k for k in keys if k not in COLLECTORS]
    if bad:
        raise HTTPException(400, f"Unknown artifacts: {bad}")
    job_id = uuid.uuid4().hex[:12]
    steps = [
        {
            "key": k,
            "label": ARTIFACT_LABELS.get(k, k),
            "category": COLLECTORS[k][2] if k in COLLECTORS else "Evidence",
            "status": "pending",
            "count": None,
            "seconds": None,
            "sha256": None,
            "error": None,
            "detail": "Queued"
        }
        for k in keys
    ]
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "case_id": case_id,
            "status": "running",
            "total": len(keys),
            "done": 0,
            "current": "",
            "current_key": "",
            "start_time": time.time(),
            "elapsed_seconds": 0.0,
            "results": {},
            "steps": steps,
            "logs": [{
                "time": time.strftime("%H:%M:%S"),
                "level": "info",
                "step": "Job",
                "message": f"Initiated collection pipeline for {len(keys)} artifacts."
            }]
        }
    threading.Thread(target=_run_job, args=(job_id, case_id, keys, user["username"]), daemon=True).start()
    return {"job_id": job_id}


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str, _=Depends(current_user)):
    if job_id not in JOBS:
        raise HTTPException(404, "Unknown job")
    j = dict(JOBS[job_id])
    if j.get("start_time"):
        if j.get("status") == "running":
            j["elapsed_seconds"] = round(time.time() - j["start_time"], 1)
        else:
            j["elapsed_seconds"] = j.get("total_duration", round(time.time() - j["start_time"], 1))
    total = j.get("total", 0)
    done = j.get("done", 0)
    j["percent"] = round((done / total) * 100) if total else 100
    return j


@app.post("/api/cases/{case_id}/recycle-bin/recover")
def recover_file_api(case_id: int, payload: dict, user=Depends(require("analyst"))):
    """Recovers a deleted file to the recovered_files directory."""
    case_or_404(case_id)
    from recycle_bin import recover_recycle_item
    item = payload.get("item")
    if not item:
        raise HTTPException(400, "Missing item data")
    dest_dir = payload.get("destination_dir") or os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "recovered_files"))
    try:
        dest_path = recover_recycle_item(item, dest_dir)
        orig_name = item.get("original_filename") or os.path.basename(dest_path)
        db.append_custody(case_id, "file_recovered", f"{orig_name} -> {dest_path}", operator=user["username"])
        return {"ok": True, "destination_path": dest_path, "filename": orig_name}
    except Exception as e:
        raise HTTPException(400, f"Recovery failed: {e}")


@app.post("/api/cases/{case_id}/files")
async def upload_file(case_id: int, file: UploadFile = File(...), user=Depends(require("analyst"))):
    """Hashes an uploaded evidence file on arrival; .evtx files are also parsed offline."""
    case_or_404(case_id)
    md5, sha = hashlib.md5(), hashlib.sha256()
    size = 0
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(file.filename or "")[1])
    try:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "File too large (200 MB limit)")
            md5.update(chunk)
            sha.update(chunk)
            tmp.write(chunk)
        tmp.close()
        name = os.path.basename(file.filename or "upload.bin")
        entry = {"file_name": name, "size_bytes": size, "md5": md5.hexdigest(), "sha256": sha.hexdigest(),
                 "uploaded_by": user["username"], "uploaded_at": db.now(), "parsed": None}
        if name.lower().endswith(".evtx"):
            try:
                events = get_event_logs(evtx_path=tmp.name)
                entry["parsed"] = f"{len(events)} events parsed"
                db.store_evidence(case_id, "event-logs", events, operator=user["username"], action="collect")
            except Exception as exc:
                entry["parsed"] = f"parse failed: {type(exc).__name__}"
        existing = db.get_all_latest_evidence(case_id).get("uploaded-files", [])
        db.store_evidence(case_id, "uploaded-files", existing + [entry], operator=user["username"], action="file_uploaded")
        return entry
    finally:
        tmp.close()
        os.unlink(tmp.name)


# ------------------------------------------------------------------ evidence

@app.get("/api/cases/{case_id}/evidence")
def evidence_overview(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    latest = {}
    for v in db.list_evidence_versions(case_id):  # newest first
        e = latest.setdefault(v["artifact_type"], {**v, "versions": 0, "label": ARTIFACT_LABELS.get(v["artifact_type"], v["artifact_type"])})
        e["versions"] += 1
    return list(latest.values())


@app.get("/api/cases/{case_id}/evidence/{key}")
def evidence_data(case_id: int, key: str, q: str = "", offset: int = 0, limit: int = 200, version: Optional[int] = None, _=Depends(current_user)):
    case_or_404(case_id)
    if version:
        ev = db.get_evidence_version(case_id, version)
        if not ev or ev["artifact_type"] != key:
            raise HTTPException(404, "Version not found")
        data, meta = ev["data"], ev
    else:
        vs = db.list_evidence_versions(case_id, key)
        if not vs:
            raise HTTPException(404, "Artifact not collected for this case")
        meta = db.get_evidence_version(case_id, vs[0]["id"])
        data = meta["data"]
    meta = {k: v for k, v in meta.items() if k != "data"}
    if isinstance(data, dict) and data and all(isinstance(v, list) for v in data.values()):  # browser history shape
        data = [{"browser": b, **row} for b, rows in data.items() for row in rows]
    if isinstance(data, list):
        if q:
            ql = q.lower()
            data = [r for r in data if ql in str(r).lower()]
        return {"meta": meta, "kind": "table", "total": len(data), "rows": data[offset:offset + limit]}
    return {"meta": meta, "kind": "record", "record": data}


@app.get("/api/cases/{case_id}/evidence/{key}/diff")
def evidence_diff(case_id: int, key: str, _=Depends(current_user)):
    """Baseline-style comparison of the two most recent collections of an artifact."""
    case_or_404(case_id)
    vs = db.list_evidence_versions(case_id, key)
    if len(vs) < 2:
        return {"available": False, "reason": "Need at least two collections of this artifact."}
    new, old = (db.get_evidence_version(case_id, v["id"]) for v in vs[:2])

    def rows(d):
        if isinstance(d, dict) and d and all(isinstance(v, list) for v in d.values()):
            d = [{"browser": b, **r} for b, rows_ in d.items() for r in rows_]
        if not isinstance(d, list):
            d = [{"key": k, "value": v} for k, v in (d or {}).items()]
        return {db.hash_data(r): r for r in d}

    a, b = rows(old["data"]), rows(new["data"])
    return {"available": True, "old": {"id": old["id"], "collected_at": old["collected_at"]}, "new": {"id": new["id"], "collected_at": new["collected_at"]},
            "added": [b[h] for h in b if h not in a][:200], "removed": [a[h] for h in a if h not in b][:200], "unchanged": len(set(a) & set(b))}


# ------------------------------------------------------------------ analysis

def _timeline_rows(evidence):
    return build_timeline(
        browser_history=evidence.get("browser-history"), usb_devices=evidence.get("usb-history"),
        event_logs=evidence.get("event-logs"), recycle_bin_items=evidence.get("recycle-bin"),
        recent_files=evidence.get("recent-files"))


def _strip_time(rows):
    return [{k: v for k, v in r.items() if k != "time"} for r in rows]


def _analysis(case_id, window_minutes=15):
    evidence = db.get_all_latest_evidence(case_id)
    timeline = _timeline_rows(evidence)
    correlations = find_correlations(timeline, window_minutes=window_minutes)
    result = intel.analyze(evidence, correlations, db.list_iocs(case_id), timeline_rows=timeline)
    flags = flag_suspicious(event_logs=evidence.get("event-logs"), usb_devices=evidence.get("usb-history"))
    for f in correlations:
        f["events"] = _strip_time(f["events"])
    return evidence, timeline, correlations, flags, result


@app.get("/api/cases/{case_id}/analysis")
def analysis(case_id: int, window_minutes: int = 15, _=Depends(current_user)):
    case_or_404(case_id)
    evidence, timeline, correlations, flags, result = _analysis(case_id, window_minutes)
    cats = {}
    for r in timeline:
        base = r["category"].split(" (")[0]
        cats[base] = cats.get(base, 0) + 1
    return {**result, "correlations": correlations, "flags": flags, "timeline_events": len(timeline),
            "timeline_categories": cats, "artifacts_collected": len(evidence),
            "system": evidence.get("system-info", {})}


@app.get("/api/cases/{case_id}/timeline")
def timeline(case_id: int, q: str = "", category: str = "", start: str = "", end: str = "", limit: int = 2000, _=Depends(current_user)):
    case_or_404(case_id)
    rows = _strip_time(_timeline_rows(db.get_all_latest_evidence(case_id)))
    if q:
        rows = [r for r in rows if q.lower() in (r["detail"] + r["category"]).lower()]
    if category:
        rows = [r for r in rows if r["category"].startswith(category)]
    if start:
        rows = [r for r in rows if r["time_str"] >= start]
    if end:
        rows = [r for r in rows if r["time_str"] <= end]
    return {"total": len(rows), "rows": rows[:limit]}


def _build_case_ai_inputs(case_id):
    evidence, timeline, correlations, flags, result = _analysis(case_id)
    high_flags = flags + [
        f"[{d['severity'].upper()}] {d['title']} ({d['technique_id']})"
        for d in result["detections"]
        if d["severity"] in ("critical", "high")
    ]
    ml_data = dict(result.get("ml") or {})
    ml_data["anomalies"] = [d for d in result["detections"] if d.get("source") == "ml"]
    custody_chain = db.verify_custody_chain(case_id)
    return evidence, timeline, correlations, high_flags, result, ml_data, custody_chain


@app.get("/api/cases/{case_id}/ai-summary")
@app.post("/api/cases/{case_id}/ai-summary")
def ai_summary(case_id: int, _=Depends(require("analyst"))):
    case_or_404(case_id)
    evidence, timeline, correlations, flags, result, ml_data, custody_chain = _build_case_ai_inputs(case_id)
    return generate_summary(
        suspicious_flags=flags,
        correlation_findings=correlations,
        system_info=evidence.get("system-info", {}),
        evidence=evidence,
        detections=result["detections"],
        timeline_rows=timeline,
        ml_results=ml_data,
        custody_status=custody_chain,
    )


@app.post("/api/cases/{case_id}/ai-ask")
def ai_ask(case_id: int, req: AiAskIn, _=Depends(require("analyst"))):
    case_or_404(case_id)
    evidence, timeline, correlations, flags, result, ml_data, custody_chain = _build_case_ai_inputs(case_id)
    bundle = build_summary_bundle(
        suspicious_flags=flags,
        correlation_findings=correlations,
        system_info=evidence.get("system-info", {}),
        detections=result["detections"],
        ml_results=ml_data,
        evidence=evidence,
        timeline_rows=timeline,
        custody_status=custody_chain,
    )
    return answer_investigation_question(
        req.question,
        bundle,
        evidence=evidence,
        timeline_rows=_strip_time(timeline),
        history=req.history,
    )


@app.post("/api/cases/{case_id}/ai-decode")
def ai_decode(case_id: int, req: AiDecodeIn, _=Depends(require("analyst"))):
    case_or_404(case_id)
    return analyze_command_snippet(req.snippet)


# ------------------------------------------------------------------ IOCs & annotations

@app.get("/api/cases/{case_id}/iocs")
def get_iocs(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    return db.list_iocs(case_id)


@app.post("/api/cases/{case_id}/iocs")
def post_ioc(case_id: int, req: IocIn, user=Depends(require("analyst"))):
    case_or_404(case_id)
    return {"id": db.add_ioc(case_id, req.kind, req.value, req.note, user["username"])}


@app.delete("/api/cases/{case_id}/iocs/{ioc_id}")
def remove_ioc(case_id: int, ioc_id: int, user=Depends(require("analyst"))):
    case_or_404(case_id)
    db.delete_ioc(case_id, ioc_id, user["username"])
    return {"deleted": ioc_id}


@app.get("/api/cases/{case_id}/annotations")
def get_annotations(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    return db.list_annotations(case_id)


@app.post("/api/cases/{case_id}/annotations")
def post_annotation(case_id: int, req: AnnotationIn, user=Depends(require("analyst"))):
    case_or_404(case_id)
    return {"id": db.add_annotation(case_id, user["username"], req.text, req.ref_type, req.ref_key)}


# ------------------------------------------------------------------ custody & integrity

@app.get("/api/cases/{case_id}/custody")
def custody(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    return {"entries": db.get_custody_log(case_id), "chain": db.verify_custody_chain(case_id)}


@app.post("/api/cases/{case_id}/verify")
def verify(case_id: int, user=Depends(require("analyst"))):
    case_or_404(case_id)
    chain = db.verify_custody_chain(case_id)
    hashes = db.verify_evidence_hashes(case_id)
    bad = [h for h in hashes if not h["ok"]]
    ok = chain["valid"] and not bad
    db.append_custody(case_id, "integrity_verified", "PASS" if ok else "FAIL", None, len(hashes), user["username"])
    return {"ok": ok, "chain": chain, "evidence_checked": len(hashes), "evidence_mismatches": bad}


# ------------------------------------------------------------------ reports & exports

@app.post("/api/cases/{case_id}/report")
def make_report(case_id: int, user=Depends(require("analyst"))):
    case = case_or_404(case_id)
    evidence, timeline, correlations, flags, result, ml_data, custody_chain = _build_case_ai_inputs(case_id)
    ai = generate_summary(
        flags,
        correlations,
        evidence.get("system-info", {}),
        evidence=evidence,
        detections=result["detections"],
        timeline_rows=timeline,
        ml_results=ml_data,
        custody_status=custody_chain,
    )
    ai["risk_level"] = f"{result['risk']['level']} ({result['risk']['score']}/100)"
    summary = (case.get("notes") or "") + f"\n\nAutomated ATT&CK analysis: {len(result['detections'])} detections, risk {result['risk']['score']}/100."
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in case["name"])[:60]
    filename = f"case_{case_id}_{safe}_{int(time.time())}.pdf"
    path = os.path.join(REPORTS_DIR, filename)
    # integrity-verify before reporting so the PDF's custody section is trustworthy
    db.append_custody(case_id, "report_requested", filename, operator=user["username"])
    generate_report(
        system_info=evidence.get("system-info", {}), browser_history=evidence.get("browser-history", {}),
        usb_devices=evidence.get("usb-history", []), event_logs=evidence.get("event-logs", []),
        hash_result=evidence.get("file-hash"), investigation_summary=summary, output_path=path,
        recycle_bin_items=evidence.get("recycle-bin", []), recent_files=evidence.get("recent-files", []),
        network_connections=evidence.get("network-connections", []), installed_programs=evidence.get("installed-programs", []),
        prefetch_files=evidence.get("prefetch", []), scheduled_tasks=evidence.get("scheduled-tasks", []),
        dns_cache=evidence.get("dns-cache", []), autorun_entries=evidence.get("autoruns", []),
        running_processes=evidence.get("running-processes", []), custody_log=db.get_custody_log(case_id),
        correlation_findings=correlations, ai_summary=ai)
    with open(path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    db.record_report_generated(case_id, filename, sha, user["username"])
    return {"filename": filename, "sha256": sha}


@app.get("/api/cases/{case_id}/report/download")
def download_report(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    entries = [e for e in db.get_custody_log(case_id) if e["action"] == "report_generated"]
    if not entries:
        raise HTTPException(404, "No report generated yet")
    path = os.path.join(REPORTS_DIR, os.path.basename(entries[-1]["artifact"]))
    if not os.path.isfile(path):
        raise HTTPException(404, "Report file missing on disk")
    return FileResponse(path, media_type="application/pdf", filename=os.path.basename(path))


@app.get("/api/cases/{case_id}/export/timeline.csv")
def export_timeline(case_id: int, _=Depends(current_user)):
    case_or_404(case_id)
    rows = _strip_time(_timeline_rows(db.get_all_latest_evidence(case_id)))
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["time_str", "category", "detail"], extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="case_{case_id}_timeline.csv"'})


@app.get("/api/cases/{case_id}/export/bundle.json")
def export_bundle(case_id: int, _=Depends(current_user)):
    """Full case bundle with a hash manifest - suitable for handing to another examiner."""
    case = case_or_404(case_id)
    evidence = db.get_all_latest_evidence(case_id)
    manifest = {k: db.hash_data(v) for k, v in evidence.items()}
    body = {"case": case, "manifest": manifest, "bundle_sha256": db.hash_data(manifest),
            "evidence": evidence, "custody": db.get_custody_log(case_id), "custody_chain": db.verify_custody_chain(case_id),
            "iocs": db.list_iocs(case_id), "annotations": db.list_annotations(case_id)}
    return JSONResponse(body, headers={"Content-Disposition": f'attachment; filename="case_{case_id}_bundle.json"'})


@app.get("/api/cases/{case_id}/export/stix.json")
def export_stix(case_id: int, _=Depends(current_user)):
    """Exports case detections and artifacts into standard STIX 2.1 Threat Intelligence bundle."""
    case = case_or_404(case_id)
    evidence, _t, correlations, flags, result = _analysis(case_id)
    stix_bundle = intel.export_stix_bundle(case, result["detections"], evidence)
    return JSONResponse(stix_bundle, headers={"Content-Disposition": f'attachment; filename="case_{case_id}_stix21.json"'})


@app.post("/api/cases/{case_id}/carve")
def trigger_carve(case_id: int, payload: dict = None, user=Depends(require("analyst"))):
    """Carves deleted and unallocated files from disk or a specified evidence file."""
    case_or_404(case_id)
    target = (payload or {}).get("target_path")
    out_dir = (payload or {}).get("output_dir") or os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "recovered_files"))
    res = run_file_recovery(target_path=target, output_dir=out_dir)
    db.store_evidence(case_id, "file-carver", res, operator=user["username"], action="file_carve")
    db.append_custody(case_id, "carve_executed", f"{res['total_recovered']} items recovered", operator=user["username"])
    return res


@app.post("/api/cases/{case_id}/scan")
def trigger_threat_scan(case_id: int, payload: dict = None, user=Depends(require("analyst"))):
    """Runs signature and YARA threat scanning across target files or directories."""
    case_or_404(case_id)
    target = (payload or {}).get("target_dir") or tempfile.gettempdir()
    res = scan_directory(target)
    db.store_evidence(case_id, "threat-scanner", res, operator=user["username"], action="threat_scan")
    db.append_custody(case_id, "threat_scan_executed", f"{res['total_hits']} hits in {res['scanned_count']} files", operator=user["username"])
    return res


# ------------------------------------------------------------------ frontend

@app.get("/", include_in_schema=False)
def index():
    path = os.path.join(FRONTEND_DIR, "index.html")
    if not os.path.isfile(path):
        return {"message": "API running. Frontend not found.", "docs": "/docs"}
    return FileResponse(path, media_type="text/html")
