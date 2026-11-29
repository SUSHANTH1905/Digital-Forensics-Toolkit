"""
autoruns.py
Lists programs configured to run automatically at logon/startup - one of the
most common places persistence mechanisms hide (both legitimate software
and malware use these locations).

Covers:
    1. Registry Run keys (per-machine and per-user):
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce
         HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run
         HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce
    2. Startup folders (shortcuts placed here run automatically at logon):
         %APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup       (per-user)
         %PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup   (all users)

This does not cover every possible persistence technique (services,
scheduled tasks - see scheduled_tasks.py - WMI subscriptions, etc), but
the Run keys and Startup folders are the most common and most frequently
checked locations in a basic forensic sweep.
"""

import os
import sys

RUN_KEY_LOCATIONS = [
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
]

STARTUP_FOLDERS = [
    (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"), "Current User"),
    (
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        "All Users",
    ),
]


def _get_run_key_entries():
    entries = []

    if sys.platform != "win32":
        return entries

    import winreg  # noqa: local import, Windows-only module

    hive_map = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}

    for reg_path, hive_name in RUN_KEY_LOCATIONS:
        hive = hive_map[hive_name]
        try:
            key = winreg.OpenKey(hive, reg_path)
        except FileNotFoundError:
            continue

        index = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            entries.append(
                {
                    "source": f"{hive_name}\\{reg_path}",
                    "name": name,
                    "command": value,
                }
            )

    return entries


def _get_startup_folder_entries():
    entries = []

    for folder, scope in STARTUP_FOLDERS:
        if not os.path.isdir(folder):
            continue
        try:
            files = os.listdir(folder)
        except PermissionError:
            continue
        for f in files:
            if f.lower() == "desktop.ini":
                continue
            entries.append(
                {
                    "source": f"Startup Folder ({scope})",
                    "name": f,
                    "command": os.path.join(folder, f),
                }
            )

    return entries


def get_autorun_entries():
    """
    Returns a list of dicts:
        {"source": ..., "name": ..., "command": ...}
    Combines registry Run/RunOnce keys and Startup folder shortcuts.
    """
    entries = []

    if sys.platform != "win32":
        print("[!] Autorun collection requires Windows. Skipping.")
        return entries

    entries.extend(_get_run_key_entries())
    entries.extend(_get_startup_folder_entries())
    return entries


def print_autorun_entries(entries):
    print("Startup / Autorun Entries")
    print("-" * 25)
    if not entries:
        print("  (no data found - not Windows, or nothing configured)")
    for e in entries:
        print(f"  [{e['source']}]  {e['name']}  ->  {e['command']}")
    print()


if __name__ == "__main__":
    data = get_autorun_entries()
    print_autorun_entries(data)
