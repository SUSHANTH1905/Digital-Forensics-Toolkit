"""
installed_programs.py
Lists installed programs by reading the Windows registry Uninstall keys:
    HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall
    HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall  (32-bit apps on 64-bit Windows)
    HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall             (per-user installs)

Useful for forensic baselining - spotting software that shouldn't be there,
or confirming what was installed and when.
"""

import sys
from datetime import datetime

UNINSTALL_PATHS = [
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
    (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
]


def _format_install_date(raw):
    """Registry InstallDate is usually stored as YYYYMMDD string."""
    if not raw:
        return "Unknown"
    try:
        return datetime.strptime(raw, "%Y%m%d").strftime("%Y-%m-%d")
    except (ValueError, TypeError):
        return str(raw)


def get_installed_programs():
    """
    Returns a list of dicts:
        {"name": ..., "version": ..., "publisher": ..., "install_date": ...}
    Sorted alphabetically by name. Skips entries with no DisplayName
    (these are usually updates/patches, not user-facing programs).
    """
    programs = []

    if sys.platform != "win32":
        print("[!] Installed programs collection requires Windows. Skipping.")
        return programs

    import winreg  # noqa: local import, Windows-only module

    hive_map = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    seen_names = set()

    for reg_path, hive_name in UNINSTALL_PATHS:
        hive = hive_map[hive_name]
        try:
            uninstall_key = winreg.OpenKey(hive, reg_path)
        except FileNotFoundError:
            continue

        index = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(uninstall_key, index)
            except OSError:
                break
            index += 1

            try:
                subkey = winreg.OpenKey(uninstall_key, subkey_name)
            except OSError:
                continue

            def _get_value(key, name, default=""):
                try:
                    value, _ = winreg.QueryValueEx(key, name)
                    return value
                except FileNotFoundError:
                    return default

            display_name = _get_value(subkey, "DisplayName")
            if not display_name:
                continue  # skip entries with no display name (patches, components)

            dedup_key = (display_name, _get_value(subkey, "DisplayVersion"))
            if dedup_key in seen_names:
                continue
            seen_names.add(dedup_key)

            programs.append(
                {
                    "name": display_name,
                    "version": _get_value(subkey, "DisplayVersion", "Unknown"),
                    "publisher": _get_value(subkey, "Publisher", "Unknown"),
                    "install_date": _format_install_date(_get_value(subkey, "InstallDate")),
                }
            )

    programs.sort(key=lambda p: p["name"].lower())
    return programs


def print_installed_programs(programs):
    print("Installed Programs")
    print("-" * 18)
    if not programs:
        print("  (no data found - not Windows)")
    for p in programs:
        print(f"  {p['name']}  |  v{p['version']}  |  {p['publisher']}  |  Installed: {p['install_date']}")
    print()


if __name__ == "__main__":
    data = get_installed_programs()
    print_installed_programs(data)
