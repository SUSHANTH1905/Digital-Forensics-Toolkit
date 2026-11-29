"""
analysis.py
Higher-level analysis on top of the raw collected artifacts:

  - build_timeline(): merges browser visits, USB connections, and event logs
    into one chronological list, so you can see everything that happened
    around a given moment in time.
  - flag_suspicious(): applies a handful of simple heuristics to highlight
    entries worth a second look (odd-hour logins, failed login clusters,
    unrecognized USB devices, etc).
  - export_csv(): writes a flat list of dict rows to a CSV file. Used for
    exporting the timeline (or any other collected list) for use in Excel
    or another tool.

None of the heuristics here are a substitute for real judgement - they're
meant to draw your eye to entries worth reviewing, not to make a verdict.
"""

import csv
from datetime import datetime


def _parse_dt(value):
    """Best-effort parse of the various timestamp string formats used across modules."""
    if not value or value == "Unknown":
        return None
    fmts = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f%z")
    for fmt in fmts:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    # last resort: ISO parser handles most remaining variants (e.g. tz offsets)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def build_timeline(
    browser_history=None,
    usb_devices=None,
    event_logs=None,
    recycle_bin_items=None,
    recent_files=None,
):
    """
    Merges all timestamped artifacts into one list of dicts, sorted newest first:
        {"time": datetime, "time_str": ..., "category": ..., "detail": ...}
    Entries whose timestamp can't be parsed are dropped from the timeline
    (they still exist in their original section of the report).
    """
    rows = []

    if browser_history:
        for browser, entries in browser_history.items():
            for e in entries:
                dt = _parse_dt(e.get("visit_time"))
                if dt:
                    rows.append(
                        {
                            "time": dt,
                            "time_str": e.get("visit_time"),
                            "category": f"Browser ({browser})",
                            "detail": e.get("url", ""),
                        }
                    )

    if usb_devices:
        for d in usb_devices:
            dt = _parse_dt(d.get("last_connected"))
            if dt:
                rows.append(
                    {
                        "time": dt,
                        "time_str": d.get("last_connected"),
                        "category": "USB",
                        "detail": f"{d.get('device_name', 'Unknown device')} ({d.get('vendor', 'Unknown vendor')})",
                    }
                )

    if event_logs:
        for e in event_logs:
            dt = _parse_dt(e.get("time_generated"))
            if dt:
                rows.append(
                    {
                        "time": dt,
                        "time_str": e.get("time_generated"),
                        "category": "Event Log",
                        "detail": f"{e.get('event_id')} - {e.get('description', '')}",
                    }
                )

    if recycle_bin_items:
        for item in recycle_bin_items:
            dt = _parse_dt(item.get("deleted_time"))
            if dt:
                rows.append(
                    {
                        "time": dt,
                        "time_str": item.get("deleted_time"),
                        "category": "Recycle Bin",
                        "detail": f"Deleted: {item.get('original_path', 'Unknown')}",
                    }
                )

    if recent_files:
        for f in recent_files:
            dt = _parse_dt(f.get("accessed_time"))
            if dt:
                rows.append(
                    {
                        "time": dt,
                        "time_str": f.get("accessed_time"),
                        "category": "Recent File",
                        "detail": f"{f.get('shortcut_name', '')} -> {f.get('target_path', '')}",
                    }
                )

    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows


# --- Suspicious activity heuristics -----------------------------------------

ODD_HOUR_START = 1   # 1am
ODD_HOUR_END = 5     # 5am
FAILED_LOGIN_CLUSTER_THRESHOLD = 3   # 3+ failed logins within FAILED_LOGIN_WINDOW_MIN
FAILED_LOGIN_WINDOW_MIN = 10


def flag_suspicious(event_logs=None, usb_devices=None, known_usb_vendors=None):
    """
    Applies simple heuristics and returns a list of human-readable flags (strings).
    This is a starting point for triage, not a verdict - always review the
    underlying data yourself.

    known_usb_vendors: optional list of vendor names the user considers
    "expected" (e.g. their own drives). Anything else gets flagged as unrecognized.
    """
    flags = []
    event_logs = event_logs or []
    usb_devices = usb_devices or []

    # 1. Odd-hour logon/logoff-adjacent startup events
    for e in event_logs:
        dt = _parse_dt(e.get("time_generated"))
        if dt and ODD_HOUR_START <= dt.hour < ODD_HOUR_END:
            flags.append(
                f"Odd-hour activity: {e.get('description', 'Event')} ({e.get('event_id')}) at {e.get('time_generated')}"
            )

    # 2. Failed login clusters (3+ failed logins within a short window)
    failed_times = sorted(
        (
            _parse_dt(e.get("time_generated"))
            for e in event_logs
            if e.get("event_id") == 4625 and _parse_dt(e.get("time_generated"))
        )
    )
    i = 0
    while i < len(failed_times):
        # collect all failed logins within FAILED_LOGIN_WINDOW_MIN of failed_times[i]
        cluster = [
            t
            for t in failed_times
            if 0 <= (t - failed_times[i]).total_seconds() <= FAILED_LOGIN_WINDOW_MIN * 60
        ]
        if len(cluster) >= FAILED_LOGIN_CLUSTER_THRESHOLD:
            flags.append(
                f"Failed login cluster: {len(cluster)} failed logins within "
                f"{FAILED_LOGIN_WINDOW_MIN} min starting {failed_times[i].strftime('%Y-%m-%d %H:%M:%S')}"
            )
            i += len(cluster)  # skip past this cluster
        else:
            i += 1

    # 3. Unrecognized USB vendors
    if known_usb_vendors:
        known_lower = {v.strip().lower() for v in known_usb_vendors if v.strip()}
        for d in usb_devices:
            vendor = (d.get("vendor") or "").strip().lower()
            if vendor and vendor not in known_lower:
                flags.append(
                    f"Unrecognized USB vendor: {d.get('device_name')} (vendor: {d.get('vendor')}), "
                    f"last connected {d.get('last_connected')}"
                )

    return flags


# --- CSV export --------------------------------------------------------------

def export_csv(rows, fieldnames, output_path):
    """
    Writes a list of dicts to a CSV file. `rows` may contain extra keys not in
    fieldnames (e.g. timeline rows carry a datetime "time" object alongside
    "time_str") - only the listed fieldnames are written.
    """
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return output_path


if __name__ == "__main__":
    # quick smoke test with dummy data
    fake_events = [
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 02:10:00"},
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 02:12:00"},
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 02:14:00"},
        {"event_id": 6005, "description": "System Startup", "time_generated": "2026-07-20 03:00:00"},
    ]
    print(flag_suspicious(event_logs=fake_events))
