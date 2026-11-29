"""
browser_history.py
Collects browsing history from Google Chrome and Microsoft Edge on Windows.

Both browsers use Chromium's SQLite 'History' file. Since the file is locked
while the browser is running, we copy it to a temp location before reading.

Chrome/Edge store timestamps as microseconds since 1601-01-01 (WebKit/Chrome epoch),
which we convert to a normal datetime.
"""

import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta

# Default Windows history file locations
BROWSER_PATHS = {
    "Chrome": os.path.expandvars(
        r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\History"
    ),
    "Edge": os.path.expandvars(
        r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\History"
    ),
}

CHROME_EPOCH = datetime(1601, 1, 1)


def _chrome_time_to_datetime(chrome_time):
    """Convert Chrome/WebKit timestamp (microseconds since 1601-01-01) to datetime."""
    if not chrome_time:
        return None
    try:
        return CHROME_EPOCH + timedelta(microseconds=int(chrome_time))
    except (ValueError, OverflowError):
        return None


def _read_history_db(db_path, limit=50):
    """Copy the locked SQLite DB to a temp file and query it."""
    if not os.path.exists(db_path):
        return []

    tmp_dir = tempfile.mkdtemp()
    tmp_path = os.path.join(tmp_dir, "History_copy.sqlite")
    shutil.copy2(db_path, tmp_path)

    results = []
    try:
        conn = sqlite3.connect(tmp_path)
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT url, title, last_visit_time
            FROM urls
            ORDER BY last_visit_time DESC
            LIMIT ?
            """,
            (limit,),
        )
        for url, title, last_visit_time in cursor.fetchall():
            visit_dt = _chrome_time_to_datetime(last_visit_time)
            results.append(
                {
                    "url": url,
                    "title": title,
                    "visit_time": visit_dt.strftime("%Y-%m-%d %H:%M:%S")
                    if visit_dt
                    else "Unknown",
                }
            )
        conn.close()
    except sqlite3.Error as e:
        print(f"[!] Error reading history DB: {e}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return results


def get_browser_history(limit_per_browser=50):
    """
    Returns a dict: { "Chrome": [...entries...], "Edge": [...entries...] }
    """
    all_history = {}
    for browser, path in BROWSER_PATHS.items():
        entries = _read_history_db(path, limit=limit_per_browser)
        all_history[browser] = entries
    return all_history


def print_browser_history(history):
    print("Browser History")
    print("-" * 15)
    for browser, entries in history.items():
        print(f"\n[{browser}] - {len(entries)} entries")
        if not entries:
            print("  (no data found - browser not installed or history empty)")
        for entry in entries[:10]:  # preview only
            print(f"  {entry['visit_time']}  {entry['url']}")
    print()


if __name__ == "__main__":
    data = get_browser_history()
    print_browser_history(data)
