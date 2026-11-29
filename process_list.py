"""
process_list.py
Snapshot of currently running processes using psutil.

Complements network_connections.py (which only shows processes with active
network activity) by listing everything running right now, regardless of
whether it's talking to the network. Useful for spotting unfamiliar process
names, processes running from unusual paths (e.g. %TEMP%, Downloads), or
processes with no signed/known publisher.

This is a point-in-time snapshot, not a historical log - see prefetch.py
for execution history instead.
"""

import psutil
from datetime import datetime


def get_running_processes(limit=500):
    """
    Returns a list of dicts:
        {"pid": ..., "name": ..., "exe": ..., "username": ...,
         "started": ..., "cmdline": ...}
    Sorted by process name. Processes psutil can't access (permission
    denied, already exited) are skipped rather than raising.
    """
    processes = []

    for proc in psutil.process_iter(
        ["pid", "name", "exe", "username", "create_time", "cmdline"]
    ):
        try:
            info = proc.info
            started = (
                datetime.fromtimestamp(info["create_time"]).strftime("%Y-%m-%d %H:%M:%S")
                if info.get("create_time")
                else "Unknown"
            )
            cmdline = " ".join(info.get("cmdline") or [])
            processes.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name") or "Unknown",
                    "exe": info.get("exe") or "Unknown",
                    "username": info.get("username") or "Unknown",
                    "started": started,
                    "cmdline": cmdline,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    processes.sort(key=lambda p: p["name"].lower())
    return processes[:limit]


def print_running_processes(processes):
    print("Running Processes")
    print("-" * 17)
    if not processes:
        print("  (no data found)")
    for p in processes:
        print(f"  PID {p['pid']:>6}  {p['name']:25}  user: {p['username']:20}  started: {p['started']}")
    print()


if __name__ == "__main__":
    data = get_running_processes()
    print_running_processes(data)
