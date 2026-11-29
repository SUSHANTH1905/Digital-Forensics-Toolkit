"""
chain_of_custody.py
Maintains an append-only log recording every piece of evidence collected
during an investigation: what was collected, when, and a SHA-256 hash of
the collected data at that moment.

This is what turns "a tool that gathered some data" into something closer
to a forensically defensible process: anyone reviewing the case afterward
can see exactly what was collected, when, and verify that the data in the
report matches what was originally captured (by recomputing the hash).

The log is append-only by convention (we only ever add entries, never
rewrite or delete existing ones) and stored as a JSON list on disk so it's
easy to read, diff, or re-hash later.

This does not (and cannot) guarantee the underlying evidence itself wasn't
tampered with before collection - only that what this tool captured, and
when, is recorded and hash-verifiable from that point forward.
"""

import hashlib
import json
import os
from datetime import datetime

DEFAULT_LOG_PATH = os.path.join(os.path.dirname(__file__), "chain_of_custody.json")


def _hash_data(data):
    """
    Computes SHA-256 over a canonical JSON serialization of `data`, so the
    same logical data always hashes the same way regardless of dict key order.
    """
    serialized = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def load_log(path=DEFAULT_LOG_PATH):
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def _append_entry(entry, path=DEFAULT_LOG_PATH):
    log = load_log(path)
    log.append(entry)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(log, f, indent=2)
    return log


def record_collection(artifact_label, data, operator=None, path=DEFAULT_LOG_PATH):
    """
    Records that a given artifact type was collected, with a hash of its
    content at that moment.

    artifact_label: human-readable name, e.g. "Browser History", "USB Devices"
    data: the collected data itself (list/dict) - hashed, not stored in full,
          to keep the log compact and to avoid duplicating potentially large
          evidence data outside the main report.
    operator: optional string identifying who ran the collection (e.g. OS
              username) - if not given, left blank rather than guessed.
    """
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": "collect",
        "artifact": artifact_label,
        "item_count": len(data) if isinstance(data, (list, dict)) else None,
        "sha256": _hash_data(data),
        "operator": operator or "",
    }
    _append_entry(entry, path)
    return entry


def record_report_generated(report_path, operator=None, custody_log_path=DEFAULT_LOG_PATH):
    """
    Records that a PDF report was generated, hashing the actual report FILE
    (not just in-memory data) so the log can later verify the exact report
    bytes haven't changed since generation.
    """
    file_hash = None
    if os.path.isfile(report_path):
        sha256 = hashlib.sha256()
        with open(report_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        file_hash = sha256.hexdigest()

    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": "report_generated",
        "artifact": os.path.basename(report_path),
        "item_count": None,
        "sha256": file_hash,
        "operator": operator or "",
    }
    _append_entry(entry, custody_log_path)
    return entry


def verify_report(report_path, custody_log_path=DEFAULT_LOG_PATH):
    """
    Recomputes the hash of a report file on disk and checks it against the
    most recent "report_generated" entry in the log for that filename.
    Returns (matched: bool, message: str).
    """
    if not os.path.isfile(report_path):
        return False, f"File not found: {report_path}"

    sha256 = hashlib.sha256()
    with open(report_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    current_hash = sha256.hexdigest()

    log = load_log(custody_log_path)
    filename = os.path.basename(report_path)
    matching_entries = [
        e for e in log if e.get("action") == "report_generated" and e.get("artifact") == filename
    ]
    if not matching_entries:
        return False, f"No chain-of-custody entry found for {filename}."

    latest = matching_entries[-1]
    if latest.get("sha256") == current_hash:
        return True, f"Hash matches chain-of-custody entry from {latest['timestamp']}."
    else:
        return False, (
            f"HASH MISMATCH: report file has changed since it was logged at {latest['timestamp']}. "
            f"Logged hash: {latest.get('sha256')}  Current hash: {current_hash}"
        )


def print_log(log):
    print("Chain of Custody Log")
    print("-" * 20)
    if not log:
        print("  (no entries yet)")
    for e in log:
        count = f"{e['item_count']} items" if e.get("item_count") is not None else ""
        print(
            f"  {e['timestamp']}  [{e['action']}]  {e['artifact']:25} {count:12} "
            f"sha256: {e.get('sha256', '')[:16]}...  operator: {e.get('operator', '')}"
        )
    print()


if __name__ == "__main__":
    # smoke test
    test_log_path = "/tmp/test_custody.json"
    if os.path.isfile(test_log_path):
        os.remove(test_log_path)

    record_collection("Browser History", [{"url": "https://example.com"}], path=test_log_path)
    record_collection("USB Devices", [{"device_name": "Test Drive"}], path=test_log_path)

    log = load_log(test_log_path)
    print_log(log)
