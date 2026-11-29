"""
scheduled_tasks.py
Lists Windows scheduled tasks via the `schtasks` command-line tool.

Scheduled tasks are a common persistence mechanism (malware and legitimate
software both use them to run at startup/login/on a timer), so listing them
is a standard part of a forensic sweep.

Uses `schtasks /query /fo csv /v` (verbose CSV output) and parses the result.
No extra Python dependencies needed - schtasks ships with Windows.
"""

import csv
import io
import subprocess
import sys


def get_scheduled_tasks(limit=300):
    """
    Returns a list of dicts with the most forensically relevant fields:
        {"task_name": ..., "status": ..., "next_run_time": ...,
         "last_run_time": ..., "last_result": ..., "author": ..., "run_as": ...}
    """
    tasks = []

    if sys.platform != "win32":
        print("[!] Scheduled tasks collection requires Windows. Skipping.")
        return tasks

    try:
        result = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/v"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        print(f"[!] Could not run schtasks: {e}")
        return tasks

    if result.returncode != 0:
        print(f"[!] schtasks returned an error: {result.stderr.strip()}")
        return tasks

    try:
        reader = csv.DictReader(io.StringIO(result.stdout))
    except csv.Error as e:
        print(f"[!] Error parsing schtasks output: {e}")
        return tasks

    seen = set()
    for row in reader:
        task_name = row.get("TaskName", "").strip()
        if not task_name or task_name in seen:
            continue
        seen.add(task_name)

        tasks.append(
            {
                "task_name": task_name,
                "status": row.get("Status", "").strip(),
                "next_run_time": row.get("Next Run Time", "").strip(),
                "last_run_time": row.get("Last Run Time", "").strip(),
                "last_result": row.get("Last Result", "").strip(),
                "author": row.get("Author", "").strip(),
                "run_as": row.get("Run As User", "").strip(),
            }
        )
        if len(tasks) >= limit:
            break

    return tasks


def print_scheduled_tasks(tasks):
    print("Scheduled Tasks")
    print("-" * 15)
    if not tasks:
        print("  (no data found - not Windows, or schtasks unavailable)")
    for t in tasks:
        print(
            f"  {t['task_name']:45} status: {t['status']:10} "
            f"next: {t['next_run_time']:20} last: {t['last_run_time']}"
        )
    print()


if __name__ == "__main__":
    data = get_scheduled_tasks()
    print_scheduled_tasks(data)
