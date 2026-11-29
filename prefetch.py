"""
prefetch.py
Lists Windows Prefetch files, which record which programs have been executed.

Prefetch files live at:
    C:\\Windows\\Prefetch\\PROGRAMNAME-HASH.pf

Full binary parsing of .pf files (to extract exact run count and last N run
timestamps) requires decompressing Windows' proprietary MAM format used since
Windows 8, which needs a dedicated library (e.g. libscca) not available as a
simple pip package. For a "basic" toolkit, we instead use filesystem metadata,
which still gives real forensic value:
    - The prefetch filename itself (program name + hash of its path)
    - The file's last-modified time, which Windows updates every time the
      program runs again  -> a reliable "last executed" timestamp
    - The file's creation time -> approximates when the program was first run

This means you get "what has run, and when was it last run" even without
deep binary parsing.
"""

import os
import sys
from datetime import datetime

PREFETCH_DIR = r"C:\Windows\Prefetch"


def get_prefetch_files(limit=200):
    """
    Returns a list of dicts, sorted by last-run time (most recent first):
        {"program": ..., "hash": ..., "first_run": ..., "last_run": ..., "file": ...}
    """
    results = []

    if sys.platform != "win32":
        print("[!] Prefetch collection requires Windows. Skipping.")
        return results

    if not os.path.isdir(PREFETCH_DIR):
        return results

    try:
        entries = [f for f in os.listdir(PREFETCH_DIR) if f.lower().endswith(".pf")]
    except PermissionError:
        print("[!] Permission denied reading Prefetch folder. Try running as Administrator.")
        return results

    for entry in entries:
        full_path = os.path.join(PREFETCH_DIR, entry)
        try:
            stat = os.stat(full_path)
        except OSError:
            continue

        name_part = os.path.splitext(entry)[0]  # PROGRAM.EXE-HHHHHHHH
        if "-" in name_part:
            program, _, file_hash = name_part.rpartition("-")
        else:
            program, file_hash = name_part, ""

        results.append(
            {
                "program": program,
                "hash": file_hash,
                "first_run": datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                "last_run": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "file": entry,
            }
        )

    results.sort(key=lambda r: r["last_run"], reverse=True)
    return results[:limit]


def print_prefetch_files(results):
    print("Prefetch (Program Execution History)")
    print("-" * 37)
    if not results:
        print("  (no data found - not Windows, or permission denied)")
    for r in results:
        print(f"  {r['program']:30} last run: {r['last_run']}  |  first seen: {r['first_run']}")
    print()


if __name__ == "__main__":
    data = get_prefetch_files()
    print_prefetch_files(data)
