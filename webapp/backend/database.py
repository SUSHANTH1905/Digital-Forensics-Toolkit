"""
webapp/backend/database.py
SQLite persistence for the advanced web app.

Tables
  users        - accounts with roles (admin / analyst / viewer)
  cases        - investigations (status, priority, tags, owner)
  evidence     - every collection is kept as an immutable version (never overwritten)
  custody_log  - per-case HASH-CHAINED ledger: each entry stores the hash of the
                 previous entry, so editing or deleting any past row breaks
                 verification of every row after it (tamper-evident)
  annotations  - analyst notes pinned to a finding / event / artifact
  iocs         - case-specific indicators of compromise (ip, domain, filename, string)

Older databases created by the first prototype are migrated in place.
"""

import hashlib
import json
import os
import sqlite3
from datetime import datetime

DB_PATH = os.environ.get("DFT_DB", os.path.join(os.path.dirname(__file__), "toolkit.db"))
GENESIS = "0" * 64


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _add_column(conn, table, column, ddl):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db():
    conn = get_connection()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            pw_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            artifact_type TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            data_json TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            item_count INTEGER,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );
        CREATE TABLE IF NOT EXISTS custody_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            artifact TEXT NOT NULL,
            sha256 TEXT,
            item_count INTEGER,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );
        CREATE TABLE IF NOT EXISTS annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            author TEXT NOT NULL,
            ref_type TEXT NOT NULL DEFAULT 'case',
            ref_key TEXT NOT NULL DEFAULT '',
            text TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );
        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            note TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );
        """
    )
    # migrations from the first prototype's schema
    _add_column(conn, "cases", "status", "TEXT NOT NULL DEFAULT 'open'")
    _add_column(conn, "cases", "priority", "TEXT NOT NULL DEFAULT 'medium'")
    _add_column(conn, "cases", "tags", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "cases", "owner", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "cases", "is_demo", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "custody_log", "operator", "TEXT NOT NULL DEFAULT 'system'")
    _add_column(conn, "custody_log", "prev_hash", "TEXT")
    _add_column(conn, "custody_log", "entry_hash", "TEXT")
    conn.commit()
    conn.close()


# --- Users ---------------------------------------------------------------------

def create_user(username, pw_hash, role="analyst"):
    conn = get_connection()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, pw_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, pw_hash, role, now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_user(username):
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_users():
    conn = get_connection()
    rows = conn.execute("SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_users():
    conn = get_connection()
    n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    return n


# --- Hashing -------------------------------------------------------------------

def hash_data(data):
    """SHA-256 over canonical JSON so key order never changes the hash."""
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _entry_hash(prev_hash, case_id, ts, action, artifact, sha256, item_count, operator):
    material = "|".join(str(x) for x in (prev_hash, case_id, ts, action, artifact, sha256 or "", item_count if item_count is not None else "", operator))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


# --- Cases ---------------------------------------------------------------------

def create_case(name, notes="", priority="medium", tags="", owner="", is_demo=False):
    conn = get_connection()
    cur = conn.execute(
        "INSERT INTO cases (name, created_at, notes, priority, tags, owner, is_demo) VALUES (?,?,?,?,?,?,?)",
        (name, now(), notes, priority, tags, owner, 1 if is_demo else 0),
    )
    conn.commit()
    case_id = cur.lastrowid
    conn.close()
    append_custody(case_id, "case_created", name, operator=owner or "system")
    return case_id


def update_case(case_id, **fields):
    allowed = {"name", "notes", "status", "priority", "tags"}
    sets = {k: v for k, v in fields.items() if k in allowed and v is not None}
    if not sets:
        return
    conn = get_connection()
    conn.execute(
        f"UPDATE cases SET {', '.join(k + ' = ?' for k in sets)} WHERE id = ?",
        (*sets.values(), case_id),
    )
    conn.commit()
    conn.close()


def list_cases():
    conn = get_connection()
    rows = conn.execute(
        """SELECT c.*,
                  (SELECT COUNT(DISTINCT artifact_type) FROM evidence e WHERE e.case_id = c.id) AS artifact_types,
                  (SELECT COALESCE(SUM(item_count),0) FROM evidence e WHERE e.case_id = c.id
                     AND e.id IN (SELECT MAX(id) FROM evidence WHERE case_id = c.id GROUP BY artifact_type)) AS total_items
           FROM cases c ORDER BY c.id DESC"""
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_case(case_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_case(case_id):
    """Permanently deletes a case and all associated evidence, logs, and metadata."""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM evidence WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM custody_log WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM annotations WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM iocs WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        conn.commit()
    finally:
        conn.close()


# --- Evidence ------------------------------------------------------------------

def store_evidence(case_id, artifact_type, data, operator="system", action="collect"):
    """Stores an immutable evidence version and appends a chained custody entry."""
    sha256 = hash_data(data)
    item_count = len(data) if isinstance(data, (list, dict)) else None
    conn = get_connection()
    conn.execute(
        "INSERT INTO evidence (case_id, artifact_type, collected_at, data_json, sha256, item_count) VALUES (?,?,?,?,?,?)",
        (case_id, artifact_type, now(), json.dumps(data, default=str), sha256, item_count),
    )
    conn.commit()
    conn.close()
    append_custody(case_id, action, artifact_type, sha256, item_count, operator)
    return sha256


def get_all_latest_evidence(case_id):
    """{artifact_type: parsed_data} for the newest version of each artifact."""
    conn = get_connection()
    rows = conn.execute(
        """SELECT artifact_type, data_json FROM evidence
           WHERE id IN (SELECT MAX(id) FROM evidence WHERE case_id = ? GROUP BY artifact_type)""",
        (case_id,),
    ).fetchall()
    conn.close()
    return {r["artifact_type"]: json.loads(r["data_json"]) for r in rows}


def list_evidence_versions(case_id, artifact_type=None):
    conn = get_connection()
    q = "SELECT id, artifact_type, collected_at, sha256, item_count FROM evidence WHERE case_id = ?"
    args = [case_id]
    if artifact_type:
        q += " AND artifact_type = ?"
        args.append(artifact_type)
    rows = conn.execute(q + " ORDER BY id DESC", args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_evidence_version(case_id, evidence_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM evidence WHERE id = ? AND case_id = ?", (evidence_id, case_id)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["data"] = json.loads(d.pop("data_json"))
    return d


# --- Chain of custody (hash-chained ledger) ---------------------------------------

def append_custody(case_id, action, artifact, sha256=None, item_count=None, operator="system"):
    ts = now()
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")  # serialise writers so the chain can't fork
        last = conn.execute(
            "SELECT entry_hash FROM custody_log WHERE case_id = ? AND entry_hash IS NOT NULL ORDER BY id DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        prev = last["entry_hash"] if last else GENESIS
        eh = _entry_hash(prev, case_id, ts, action, artifact, sha256, item_count, operator)
        conn.execute(
            """INSERT INTO custody_log (case_id, timestamp, action, artifact, sha256, item_count, operator, prev_hash, entry_hash)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (case_id, ts, action, artifact, sha256, item_count, operator, prev, eh),
        )
        conn.commit()
        return eh
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def record_report_generated(case_id, report_filename, sha256, operator="system"):
    append_custody(case_id, "report_generated", report_filename, sha256, None, operator)


def get_custody_log(case_id):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM custody_log WHERE case_id = ? ORDER BY id ASC", (case_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def verify_custody_chain(case_id):
    """
    Recomputes every link. Returns {valid, entries, broken_at, legacy} where
    broken_at is the id of the first entry that does not match.
    Entries written by the first prototype (no hashes) are reported as `legacy`.
    """
    log = get_custody_log(case_id)
    prev = GENESIS
    broken_at, legacy = None, 0
    for e in log:
        if not e["entry_hash"]:
            legacy += 1
            continue
        expected = _entry_hash(prev, case_id, e["timestamp"], e["action"], e["artifact"], e["sha256"], e["item_count"], e["operator"])
        if e["prev_hash"] != prev or e["entry_hash"] != expected:
            broken_at = e["id"]
            break
        prev = e["entry_hash"]
    return {"valid": broken_at is None, "entries": len(log), "broken_at": broken_at, "legacy": legacy,
            "head": prev if broken_at is None else None}


def verify_evidence_hashes(case_id):
    """Re-hashes every stored evidence version and compares with the recorded SHA-256."""
    conn = get_connection()
    rows = conn.execute("SELECT id, artifact_type, data_json, sha256 FROM evidence WHERE case_id = ?", (case_id,)).fetchall()
    conn.close()
    results = []
    for r in rows:
        actual = hash_data(json.loads(r["data_json"]))
        results.append({"id": r["id"], "artifact": r["artifact_type"], "expected": r["sha256"], "actual": actual, "ok": actual == r["sha256"]})
    return results


# --- Annotations & IOCs --------------------------------------------------------------

def add_annotation(case_id, author, text, ref_type="case", ref_key=""):
    conn = get_connection()
    cur = conn.execute(
        "INSERT INTO annotations (case_id, created_at, author, ref_type, ref_key, text) VALUES (?,?,?,?,?,?)",
        (case_id, now(), author, ref_type, ref_key, text),
    )
    conn.commit()
    conn.close()
    append_custody(case_id, "annotation_added", f"{ref_type}:{ref_key}"[:80], operator=author)
    return cur.lastrowid


def list_annotations(case_id):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM annotations WHERE case_id = ? ORDER BY id DESC", (case_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_ioc(case_id, kind, value, note="", operator="system"):
    conn = get_connection()
    cur = conn.execute(
        "INSERT INTO iocs (case_id, kind, value, note, created_at) VALUES (?,?,?,?,?)",
        (case_id, kind, value, note, now()),
    )
    conn.commit()
    conn.close()
    append_custody(case_id, "ioc_added", f"{kind}:{value}"[:80], operator=operator)
    return cur.lastrowid


def list_iocs(case_id):
    conn = get_connection()
    rows = conn.execute("SELECT * FROM iocs WHERE case_id = ? ORDER BY id DESC", (case_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_ioc(case_id, ioc_id, operator="system"):
    conn = get_connection()
    conn.execute("DELETE FROM iocs WHERE id = ? AND case_id = ?", (ioc_id, case_id))
    conn.commit()
    conn.close()
    append_custody(case_id, "ioc_removed", str(ioc_id), operator=operator)


# --- Admin Database Management ------------------------------------------------------

ADMIN_ALLOWED_TABLES = {"users", "cases", "evidence", "custody_log", "annotations", "iocs"}
ADMIN_UPDATABLE_COLUMNS = {
    "users": {"role"},
    "cases": {"name", "notes", "status", "priority", "tags"},
    "annotations": {"text"},
    "iocs": {"kind", "value", "note"},
}


def get_database_stats():
    """Returns database size, integrity status, SQLite version, and table statistics."""
    conn = get_connection()
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        tables_list = []
        table_counts = {}
        for t in sorted(ADMIN_ALLOWED_TABLES):
            count = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({t})")]
            tables_list.append({"name": t, "row_count": count, "columns": cols})
            table_counts[t] = count

        file_size = os.path.getsize(DB_PATH) if os.path.isfile(DB_PATH) else 0
        file_size_mb = round(file_size / (1024 * 1024), 2)
        return {
            "database_path": DB_PATH,
            "file_path": DB_PATH,
            "file_size_bytes": file_size,
            "file_size_mb": file_size_mb,
            "file_size_formatted": f"{file_size_mb} MB" if file_size_mb >= 1 else f"{round(file_size / 1024, 1)} KB",
            "sqlite_version": sqlite3.sqlite_version,
            "integrity_check": integrity,
            "journal_mode": journal_mode,
            "page_size": page_size,
            "page_count": page_count,
            "tables": table_counts,
            "tables_list": tables_list,
        }
    finally:
        conn.close()


def get_table_records(table_name, limit=50, offset=0, search=""):
    """Fetches paginated, sanitized records from an allowed table."""
    if table_name not in ADMIN_ALLOWED_TABLES:
        raise ValueError(f"Table '{table_name}' is not accessible.")

    conn = get_connection()
    try:
        cols_info = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        cols = [r["name"] for r in cols_info]
        # Never expose password hashes even to the admin interface
        select_cols = [c if c != "pw_hash" else "'[PROTECTED_HASH]' AS pw_hash" for c in cols]
        select_sql = ", ".join(select_cols)

        where_clause = ""
        params = []
        if search:
            # Search across text columns
            text_cols = [r["name"] for r in cols_info if "TEXT" in (r["type"] or "").upper() and r["name"] != "pw_hash"]
            if text_cols:
                where_clause = " WHERE " + " OR ".join(f"{c} LIKE ?" for c in text_cols)
                params = [f"%{search}%"] * len(text_cols)

        count_sql = f"SELECT COUNT(*) FROM {table_name}{where_clause}"
        total = conn.execute(count_sql, params).fetchone()[0]

        query_sql = f"SELECT {select_sql} FROM {table_name}{where_clause} ORDER BY id DESC LIMIT ? OFFSET ?"
        rows = conn.execute(query_sql, params + [limit, offset]).fetchall()
        records = [dict(r) for r in rows]

        return {
            "table": table_name,
            "columns": cols,
            "total": total,
            "limit": limit,
            "offset": offset,
            "records": records,
        }
    finally:
        conn.close()


def delete_record(table_name, record_id):
    """Deletes a record from an allowed table with safeguards."""
    if table_name not in ADMIN_ALLOWED_TABLES:
        raise ValueError(f"Table '{table_name}' is not accessible.")

    if table_name == "cases":
        delete_case(record_id)
        return True

    conn = get_connection()
    try:
        if table_name == "users":
            user = conn.execute("SELECT role FROM users WHERE id = ?", (record_id,)).fetchone()
            if user and user["role"] == "admin":
                admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
                if admin_count <= 1:
                    raise ValueError("Cannot delete the last remaining administrator account.")

        conn.execute(f"DELETE FROM {table_name} WHERE id = ?", (record_id,))
        conn.commit()
        return True
    finally:
        conn.close()


def update_record(table_name, record_id, updates):
    """Updates allowed columns on an allowed table."""
    if table_name not in ADMIN_ALLOWED_TABLES:
        raise ValueError(f"Table '{table_name}' is not accessible.")

    allowed = ADMIN_UPDATABLE_COLUMNS.get(table_name, set())
    valid_updates = {k: v for k, v in updates.items() if k in allowed}
    if not valid_updates:
        raise ValueError(f"No valid updatable fields provided for table '{table_name}'.")

    conn = get_connection()
    try:
        set_sql = ", ".join(f"{k} = ?" for k in valid_updates.keys())
        params = list(valid_updates.values()) + [record_id]
        conn.execute(f"UPDATE {table_name} SET {set_sql} WHERE id = ?", params)
        conn.commit()
        return True
    finally:
        conn.close()
