"""
baseline.py
Saves a snapshot of collected data (installed programs, USB devices,
scheduled tasks) to a JSON file, and later compares a fresh collection
against that saved baseline to highlight what's new or missing.

This is the same idea real endpoint monitoring tools use: it's not about
analyzing one point in time in isolation, it's about noticing *change*
between two points in time - a new scheduled task, a USB device that's
never been seen before, a program that got installed since your last check.

Usage pattern:
    snapshot = build_snapshot(installed_programs, usb_devices, scheduled_tasks)
    save_baseline(snapshot, "baseline.json")
    ... time passes, system changes ...
    new_snapshot = build_snapshot(installed_programs, usb_devices, scheduled_tasks)
    diff = compare_to_baseline(new_snapshot, "baseline.json")
"""

import json
import os
from datetime import datetime


def build_snapshot(installed_programs=None, usb_devices=None, scheduled_tasks=None, autorun_entries=None):
    """
    Reduces each artifact list down to a set of identity keys, so comparison
    is based on "does this thing exist" rather than exact-field matching
    (e.g. a program's version bump would otherwise look like a totally new
    program).
    """
    return {
        "captured_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "installed_programs": sorted(
            {p.get("name", "") for p in (installed_programs or []) if p.get("name")}
        ),
        "usb_devices": sorted(
            {
                f"{d.get('device_name', '')}|{d.get('vendor', '')}"
                for d in (usb_devices or [])
            }
        ),
        "scheduled_tasks": sorted(
            {t.get("task_name", "") for t in (scheduled_tasks or []) if t.get("task_name")}
        ),
        "autorun_entries": sorted(
            {
                f"{e.get('source', '')}|{e.get('name', '')}"
                for e in (autorun_entries or [])
            }
        ),
    }


def save_baseline(snapshot, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2)
    return path


def load_baseline(path):
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compare_to_baseline(current_snapshot, baseline_path):
    """
    Returns a dict of differences per category:
        {
          "baseline_captured_at": ... or None if no baseline existed,
          "installed_programs": {"added": [...], "removed": [...]},
          "usb_devices": {"added": [...], "removed": [...]},
          "scheduled_tasks": {"added": [...], "removed": [...]},
        }
    If no baseline file exists yet, all "added" lists equal the current
    snapshot's items and "removed" is empty (nothing to compare against).
    """
    baseline = load_baseline(baseline_path)

    result = {"baseline_captured_at": baseline["captured_at"] if baseline else None}

    for category in ("installed_programs", "usb_devices", "scheduled_tasks", "autorun_entries"):
        current_items = set(current_snapshot.get(category, []))
        baseline_items = set(baseline.get(category, [])) if baseline else set()

        result[category] = {
            "added": sorted(current_items - baseline_items),
            "removed": sorted(baseline_items - current_items),
        }

    return result


def format_diff_summary(diff):
    """Human-readable multi-line summary of a compare_to_baseline() result."""
    lines = []
    if diff["baseline_captured_at"] is None:
        lines.append("No prior baseline found - this run will become the new baseline.")
    else:
        lines.append(f"Comparing against baseline captured: {diff['baseline_captured_at']}")

    for category, label in (
        ("installed_programs", "Installed Programs"),
        ("usb_devices", "USB Devices"),
        ("scheduled_tasks", "Scheduled Tasks"),
        ("autorun_entries", "Startup/Autorun Entries"),
    ):
        added = diff[category]["added"]
        removed = diff[category]["removed"]
        if not added and not removed:
            continue
        lines.append(f"\n{label}:")
        for item in added:
            lines.append(f"  + NEW: {item}")
        for item in removed:
            lines.append(f"  - REMOVED: {item}")

    if len(lines) == 1:
        lines.append("No changes detected since baseline.")

    return "\n".join(lines)


if __name__ == "__main__":
    # smoke test
    snap1 = build_snapshot(
        installed_programs=[{"name": "Firefox"}, {"name": "VLC"}],
        usb_devices=[{"device_name": "SanDisk", "vendor": "SanDisk"}],
        scheduled_tasks=[{"task_name": "\\Microsoft\\Windows\\Backup"}],
    )
    save_baseline(snap1, "/tmp/test_baseline.json")

    snap2 = build_snapshot(
        installed_programs=[{"name": "Firefox"}, {"name": "Suspicious Tool"}],
        usb_devices=[{"device_name": "SanDisk", "vendor": "SanDisk"}, {"device_name": "Unknown", "vendor": "VendorX"}],
        scheduled_tasks=[{"task_name": "\\Microsoft\\Windows\\Backup"}, {"task_name": "\\Weird\\Persistence"}],
    )
    diff = compare_to_baseline(snap2, "/tmp/test_baseline.json")
    print(format_diff_summary(diff))
