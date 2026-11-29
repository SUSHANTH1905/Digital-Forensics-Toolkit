"""
correlation.py
Rule-based cross-artifact correlation: looks for meaningful *sequences* of
events across different evidence types within a short time window, rather
than flagging each artifact type in isolation (that's what analysis.py's
flag_suspicious() already does).

This is the same idea your friend's project doc describes in Phase 7:
"USB insertion followed by browser downloads" - i.e. individual events are
often unremarkable, but their *order and proximity in time* can suggest a
pattern worth a closer look (data staged to a USB drive, cleanup after an
action, a login that finally succeeds after a string of failures, etc).

Like analysis.flag_suspicious(), these are heuristics to help you triage
faster - not conclusions. Every finding here should be verified by looking
at the underlying artifacts yourself.

Works on the same timeline rows produced by analysis.build_timeline():
    {"time": datetime, "time_str": ..., "category": ..., "detail": ...}
"""

from datetime import timedelta

# Domains commonly used for file transfer/exfiltration - a visit here
# followed shortly by USB activity (or vice versa) is worth a second look.
FILE_TRANSFER_DOMAINS = (
    "drive.google.com",
    "dropbox.com",
    "wetransfer.com",
    "mega.nz",
    "onedrive.live.com",
    "send.exploit.in",
    "file.io",
    "transfernow.net",
)


def _within_window(a, b, minutes):
    return abs((a["time"] - b["time"]).total_seconds()) <= minutes * 60


def find_correlations(timeline_rows, window_minutes=15):
    """
    Scans timeline_rows (as produced by analysis.build_timeline, sorted
    newest-first) for cross-category event sequences. Returns a list of
    finding dicts:
        {"pattern": ..., "description": ..., "events": [row, row, ...]}
    `events` are the specific timeline rows involved, in chronological order.
    """
    findings = []
    if not timeline_rows:
        return findings

    # work in chronological (oldest-first) order for sequence detection
    rows = sorted(timeline_rows, key=lambda r: r["time"])

    usb_rows = [r for r in rows if r["category"] == "USB"]
    browser_rows = [r for r in rows if r["category"].startswith("Browser")]
    recent_file_rows = [r for r in rows if r["category"] == "Recent File"]
    recycle_rows = [r for r in rows if r["category"] == "Recycle Bin"]
    event_log_rows = [r for r in rows if r["category"] == "Event Log"]

    # --- Rule 1: USB connect followed by browser/file activity ------------
    for usb in usb_rows:
        nearby = [
            r for r in (browser_rows + recent_file_rows)
            if r["time"] >= usb["time"] and _within_window(usb, r, window_minutes)
        ]
        if nearby:
            findings.append(
                {
                    "pattern": "USB followed by file/browser activity",
                    "description": (
                        f"USB device activity at {usb['time_str']} was followed by "
                        f"{len(nearby)} browser/file event(s) within {window_minutes} minutes. "
                        "Could indicate files being moved to/from the device - worth reviewing "
                        "what was accessed."
                    ),
                    "events": [usb] + nearby,
                }
            )

    # --- Rule 2: file-transfer site visit near USB activity ----------------
    transfer_visits = [
        r for r in browser_rows
        if any(domain in r["detail"].lower() for domain in FILE_TRANSFER_DOMAINS)
    ]
    for visit in transfer_visits:
        nearby_usb = [u for u in usb_rows if _within_window(visit, u, window_minutes)]
        if nearby_usb:
            findings.append(
                {
                    "pattern": "File-transfer site visit near USB activity",
                    "description": (
                        f"A visit to a file-transfer/cloud-storage site at {visit['time_str']} "
                        f"occurred within {window_minutes} minutes of USB device activity. "
                        "Possible data transfer to/from removable media - worth reviewing."
                    ),
                    "events": sorted([visit] + nearby_usb, key=lambda r: r["time"]),
                }
            )

    # --- Rule 3: USB activity followed shortly by Recycle Bin deletion -----
    for usb in usb_rows:
        nearby_deletions = [
            r for r in recycle_rows
            if r["time"] >= usb["time"] and _within_window(usb, r, window_minutes)
        ]
        if nearby_deletions:
            findings.append(
                {
                    "pattern": "USB activity followed by file deletion",
                    "description": (
                        f"USB device activity at {usb['time_str']} was followed by "
                        f"{len(nearby_deletions)} file deletion(s) within {window_minutes} minutes. "
                        "Could indicate cleanup after copying files - worth reviewing what was deleted."
                    ),
                    "events": [usb] + nearby_deletions,
                }
            )

    # --- Rule 4: failed logins immediately followed by a successful login --
    failed_logins = [r for r in event_log_rows if r["detail"].startswith("4625")]
    successful_logins = [r for r in event_log_rows if r["detail"].startswith("4624")]
    for fail in failed_logins:
        following_success = [
            r for r in successful_logins
            if r["time"] >= fail["time"] and _within_window(fail, r, window_minutes)
        ]
        if following_success:
            findings.append(
                {
                    "pattern": "Failed login(s) followed by a successful login",
                    "description": (
                        f"A failed login at {fail['time_str']} was followed by a successful "
                        f"login within {window_minutes} minutes. Could be normal (mistyped "
                        "password) or could indicate a guessed/brute-forced credential - "
                        "worth confirming who logged in."
                    ),
                    "events": [fail] + following_success,
                }
            )

    return findings


def format_findings(findings):
    """Human-readable multi-line summary of find_correlations() output."""
    if not findings:
        return "No cross-artifact correlations found with the current data and time window."

    lines = [f"{len(findings)} correlation(s) found:\n"]
    for i, f in enumerate(findings, 1):
        lines.append(f"{i}. [{f['pattern']}]")
        lines.append(f"   {f['description']}")
        for e in f["events"]:
            lines.append(f"     - {e['time_str']}  ({e['category']})  {e['detail']}")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    # smoke test with synthetic timeline data
    from datetime import datetime

    def _row(time_str, category, detail):
        return {
            "time": datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S"),
            "time_str": time_str,
            "category": category,
            "detail": detail,
        }

    fake_timeline = [
        _row("2026-07-20 02:10:00", "Event Log", "4625 - Failed Login"),
        _row("2026-07-20 02:12:00", "Event Log", "4625 - Failed Login"),
        _row("2026-07-20 02:15:00", "Event Log", "4624 - Successful Login"),
        _row("2026-06-25 04:57:23", "USB", "SanDisk USB Device (SanDisk)"),
        _row("2026-06-25 05:02:00", "Browser (Chrome)", "https://drive.google.com/drive/folders/xyz"),
        _row("2026-06-25 05:10:00", "Recycle Bin", "Deleted: C:\\Users\\test\\Documents\\secret.docx"),
    ]

    findings = find_correlations(fake_timeline)
    print(format_findings(findings))
