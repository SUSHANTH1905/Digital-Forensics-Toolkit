"""
recent_files.py
Collects recently opened / accessed files from Windows' "Recent Items" folder:
    %APPDATA%\\Microsoft\\Windows\\Recent

This folder contains .lnk (shortcut) files pointing at recently opened
documents. We don't fully parse the shortcut binary format - instead we
extract the target path via the shell if available, and fall back to just
reporting the shortcut name and its own timestamps (creation/modification),
which still tell you *when* something was opened even without pywin32.
"""

import os
import sys
from datetime import datetime

RECENT_FOLDER = os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Recent")


def _resolve_shortcut_target(lnk_path):
    """
    Attempt to resolve a .lnk file's target path using pywin32's shell COM
    interface. Returns None if pywin32 isn't available or resolution fails.
    """
    try:
        import pythoncom
        from win32com.shell import shell, shellcon  # noqa

        pythoncom.CoInitialize()
        shell_link = pythoncom.CoCreateInstance(
            shell.CLSID_ShellLink,
            None,
            pythoncom.CLSCTX_INPROC_SERVER,
            shell.IID_IShellLink,
        )
        persist_file = shell_link.QueryInterface(pythoncom.IID_IPersistFile)
        persist_file.Load(lnk_path)
        target_path, _ = shell_link.GetPath(0)
        return target_path or None
    except Exception:
        return None


def get_recent_files(limit=100):
    """
    Returns a list of dicts:
        {"shortcut_name": ..., "target_path": ..., "accessed_time": ...}
    Sorted newest first by the .lnk file's own modification time.
    """
    files = []

    if sys.platform != "win32":
        print("[!] Recent files collection requires Windows. Skipping.")
        return files

    if not os.path.isdir(RECENT_FOLDER):
        return files

    try:
        entries = [f for f in os.listdir(RECENT_FOLDER) if f.lower().endswith(".lnk")]
    except PermissionError:
        print("[!] Permission denied reading Recent folder.")
        return files

    records = []
    for entry in entries:
        full_path = os.path.join(RECENT_FOLDER, entry)
        try:
            mtime = os.path.getmtime(full_path)
        except OSError:
            continue
        records.append((mtime, entry, full_path))

    records.sort(key=lambda r: r[0], reverse=True)

    for mtime, entry, full_path in records[:limit]:
        target = _resolve_shortcut_target(full_path)
        files.append(
            {
                "shortcut_name": os.path.splitext(entry)[0],
                "target_path": target or "(target not resolved - install pywin32)",
                "accessed_time": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S"),
            }
        )

    return files


def print_recent_files(files):
    print("Recently Opened Files")
    print("-" * 21)
    if not files:
        print("  (no data found - not Windows, or Recent folder empty)")
    for f in files:
        print(f"  {f['accessed_time']}  |  {f['shortcut_name']}  ->  {f['target_path']}")
    print()


if __name__ == "__main__":
    data = get_recent_files()
    print_recent_files(data)
