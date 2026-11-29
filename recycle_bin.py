"""
recycle_bin.py
Scans the Windows Recycle Bin for deleted files.

Modern Windows stores deleted items under:
    C:\\$Recycle.Bin\\<user SID>\\
Each deleted file has two parts:
    $Rxxxxxx.<ext>  - the actual (renamed) file content
    $Ixxxxxx.<ext>  - metadata: original path, original size, deletion time

The $I file format (Vista+):
    bytes 0-7   : header/version (usually 2 for Win10+)
    bytes 8-15  : original file size (int64)
    bytes 16-23 : deletion time (Windows FILETIME, int64)
    bytes 24+   : original file path length (int32) then UTF-16LE path (Win10+)
                  (Vista/7 used a fixed-length ANSI/UTF-16 path field instead)

This module targets the Windows 10/11 $I format. It degrades gracefully
(returns an empty list) on any parsing error or on non-Windows systems.
"""

import os
import struct
import sys
from datetime import datetime, timedelta

import os
import shutil
import string
import struct
import sys
from datetime import datetime, timedelta

DEFAULT_RECYCLE_BIN_ROOT = r"C:\$Recycle.Bin"
WINDOWS_EPOCH = datetime(1601, 1, 1)


def _get_recycle_bin_roots():
    """Detects $Recycle.Bin folders across all mounted drive letters on Windows."""
    roots = []
    if sys.platform != "win32":
        return roots

    for letter in string.ascii_uppercase:
        drive_root = f"{letter}:\\"
        if os.path.exists(drive_root):
            cand = os.path.join(drive_root, "$Recycle.Bin")
            if os.path.isdir(cand):
                roots.append(cand)
    return roots if roots else ([DEFAULT_RECYCLE_BIN_ROOT] if os.path.isdir(DEFAULT_RECYCLE_BIN_ROOT) else [])


def _filetime_to_datetime(filetime):
    if not filetime:
        return None
    try:
        return WINDOWS_EPOCH + timedelta(microseconds=filetime / 10)
    except (OverflowError, ValueError):
        return None


def _parse_index_file(path):
    """Parse a single $I metadata file. Returns dict or None on failure."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except (OSError, PermissionError):
        return None

    if len(data) < 24:
        return None

    try:
        file_size = struct.unpack("<q", data[8:16])[0]
        deleted_filetime = struct.unpack("<q", data[16:24])[0]

        if len(data) >= 28:
            path_len = struct.unpack("<i", data[24:28])[0]
            path_bytes = data[28:28 + (path_len * 2)]
            original_path = path_bytes.decode("utf-16le", errors="replace")
        else:
            original_path = data[24:].decode("utf-16le", errors="replace")

        deleted_dt = _filetime_to_datetime(deleted_filetime)
        clean_path = original_path.strip("\x00")

        sid_dir = os.path.dirname(path)
        base_name = os.path.basename(path)
        payload_name = "$R" + base_name[2:] if base_name.startswith("$I") else None
        payload_path = os.path.join(sid_dir, payload_name) if payload_name else None
        has_payload = os.path.isfile(payload_path) if payload_path else False

        return {
            "original_path": clean_path,
            "original_filename": os.path.basename(clean_path) if clean_path else "unknown_file",
            "file_size": file_size,
            "deleted_time": deleted_dt.strftime("%Y-%m-%d %H:%M:%S") if deleted_dt else "Unknown",
            "index_path": path,
            "payload_path": payload_path if has_payload else None,
            "is_recoverable": has_payload,
        }
    except (struct.error, UnicodeDecodeError, IndexError):
        return None


def get_recycle_bin_items(max_items=200):
    """
    Returns a list of dicts:
        {"original_path": ..., "file_size": ..., "deleted_time": ..., "index_file": ...,
         "payload_path": ..., "is_recoverable": ...}
    """
    items = []

    if sys.platform != "win32":
        return items

    roots = _get_recycle_bin_roots()
    if not roots:
        return items

    for rb_root in roots:
        try:
            sid_dirs = [
                os.path.join(rb_root, d)
                for d in os.listdir(rb_root)
                if os.path.isdir(os.path.join(rb_root, d))
            ]
        except PermissionError:
            continue

        for sid_dir in sid_dirs:
            try:
                entries = os.listdir(sid_dir)
            except PermissionError:
                continue

            for entry in entries:
                if not entry.startswith("$I"):
                    continue
                index_path = os.path.join(sid_dir, entry)
                parsed = _parse_index_file(index_path)
                if parsed:
                    parsed["index_file"] = entry
                    items.append(parsed)
                    if len(items) >= max_items:
                        return items

    return items


def recover_recycle_item(item_or_index_path, target_dir="recovered_files"):
    """
    Recovers a deleted file from the Windows Recycle Bin payload ($R...)
    back to target_dir using its original file name.
    """
    os.makedirs(target_dir, exist_ok=True)
    if isinstance(item_or_index_path, dict):
        payload_path = item_or_index_path.get("payload_path")
        orig_name = item_or_index_path.get("original_filename") or "recovered_file"
    else:
        parsed = _parse_index_file(item_or_index_path)
        if not parsed or not parsed.get("payload_path"):
            raise FileNotFoundError("Could not find payload file for the given index file.")
        payload_path = parsed["payload_path"]
        orig_name = parsed["original_filename"]

    if not payload_path or not os.path.isfile(payload_path):
        raise FileNotFoundError(f"Recoverable payload not found on disk at: {payload_path}")

    dest = os.path.join(target_dir, orig_name)
    shutil.copy2(payload_path, dest)
    return dest


def print_recycle_bin_items(items):
    print("Recycle Bin")
    print("-" * 11)
    if not items:
        print("  (no data found - not Windows, Recycle Bin empty, or permission denied)")
    for item in items:
        status = "[RECOVERABLE]" if item.get("is_recoverable") else "[METADATA ONLY]"
        print(
            f"  {item['deleted_time']}  |  {item['original_path']}  |  {item['file_size']} bytes  |  {status}"
        )
    print()


if __name__ == "__main__":
    data = get_recycle_bin_items()
    print_recycle_bin_items(data)
