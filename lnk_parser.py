"""
lnk_parser.py
Forensic Windows Shell Link (.LNK) and JumpList Parser.
Extracts target execution paths, original file sizes, volume serial numbers, drive types,
and access timestamps without requiring external C libraries.
"""

import glob
import os
import struct
from datetime import datetime

DRIVE_TYPES = {
    0: "DRIVE_UNKNOWN",
    1: "DRIVE_NO_ROOT_DIR",
    2: "DRIVE_REMOVABLE (USB/Floppy)",
    3: "DRIVE_FIXED (Hard Disk/SSD)",
    4: "DRIVE_REMOTE (Network Share)",
    5: "DRIVE_CDROM",
    6: "DRIVE_RAMDISK",
}


def _filetime_to_str(ft):
    if not ft:
        return "Unknown"
    try:
        epoch = (ft - 116444736000000000) / 10000000
        return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "Unknown"


def parse_lnk_file(filepath):
    """
    Parses a single Windows .lnk file per Microsoft MS-SHLLINK specification.
    """
    try:
        with open(filepath, "rb") as f:
            data = f.read(10240)  # Header + LinkInfo usually within first 10KB
    except Exception:
        return None

    if len(data) < 76 or data[0:4] != b"\x4C\x00\x00\x00":  # Header size must be 0x4C (76)
        return None

    # Verify LinkCLSID: 00021401-0000-0000-C000-000000000046
    clsid = data[4:20]
    expected_clsid = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    if clsid != expected_clsid:
        return None

    flags = struct.unpack_from("<I", data, 20)[0]
    has_target_id_list = bool(flags & 0x01)
    has_link_info = bool(flags & 0x02)

    # Timestamps
    ctime = struct.unpack_from("<Q", data, 28)[0]
    atime = struct.unpack_from("<Q", data, 36)[0]
    mtime = struct.unpack_from("<Q", data, 44)[0]
    target_file_size = struct.unpack_from("<I", data, 52)[0]

    offset = 76
    if has_target_id_list and offset + 2 <= len(data):
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size

    local_path = ""
    drive_type_str = "Unknown"
    volume_serial = ""

    if has_link_info and offset + 4 <= len(data):
        link_info_size = struct.unpack_from("<I", data, offset)[0]
        if link_info_size >= 28 and offset + link_info_size <= len(data):
            link_info_header_size = struct.unpack_from("<I", data, offset + 4)[0]
            link_info_flags = struct.unpack_from("<I", data, offset + 8)[0]
            vol_id_offset = struct.unpack_from("<I", data, offset + 12)[0]
            local_base_offset = struct.unpack_from("<I", data, offset + 16)[0]

            # Volume info
            if link_info_flags & 0x01 and vol_id_offset > 0:
                v_off = offset + vol_id_offset
                if v_off + 16 <= len(data):
                    drive_type = struct.unpack_from("<I", data, v_off + 4)[0]
                    drive_type_str = DRIVE_TYPES.get(drive_type, f"TYPE_{drive_type}")
                    v_serial = struct.unpack_from("<I", data, v_off + 8)[0]
                    volume_serial = f"{v_serial:08X}"

            # Local base path
            if local_base_offset > 0 and offset + local_base_offset < len(data):
                p_raw = data[offset + local_base_offset : offset + link_info_size]
                null_pos = p_raw.find(b"\x00")
                if null_pos != -1:
                    p_raw = p_raw[:null_pos]
                local_path = p_raw.decode("latin-1", errors="ignore")

    # If local path is empty, search ASCII strings in file
    if not local_path:
        for match in glob.os.re.finditer(rb"[A-Za-z]:\\[A-Za-z0-9_\-\.\\]+", data):
            local_path = match.group(0).decode("latin-1", errors="ignore")
            break

    try:
        lnk_mtime = datetime.fromtimestamp(os.path.getmtime(filepath)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        lnk_mtime = "Unknown"

    return {
        "lnk_filename": os.path.basename(filepath),
        "lnk_path": filepath,
        "lnk_timestamp": lnk_mtime,
        "target_path": local_path or "Unknown",
        "target_file_size": target_file_size,
        "target_created": _filetime_to_str(ctime),
        "target_modified": _filetime_to_str(mtime),
        "target_accessed": _filetime_to_str(atime),
        "drive_type": drive_type_str,
        "volume_serial": volume_serial,
    }


def get_lnk_artifacts(limit=50):
    """
    Scans Windows Recent folders and Jump Lists across the system for .lnk artifacts.
    """
    results = []
    candidate_folders = []

    appdata = os.environ.get("APPDATA")
    if appdata:
        candidate_folders.append(os.path.join(appdata, "Microsoft", "Windows", "Recent"))
        candidate_folders.append(os.path.join(appdata, "Microsoft", "Windows", "Recent", "CustomDestinations"))
        candidate_folders.append(os.path.join(appdata, "Microsoft", "Windows", "Recent", "AutomaticDestinations"))

    # Also search C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent
    sys_drive = os.environ.get("SystemDrive", "C:")
    candidate_folders.extend(glob.glob(os.path.join(sys_drive, "\\Users", "*", "AppData", "Roaming", "Microsoft", "Windows", "Recent")))

    seen_files = set()
    for folder in candidate_folders:
        if not os.path.isdir(folder):
            continue
        try:
            for entry in os.listdir(folder):
                if entry.lower().endswith(".lnk") or entry.lower().endswith(".automaticdestinations-ms"):
                    full_p = os.path.join(folder, entry)
                    if full_p.lower() not in seen_files and os.path.isfile(full_p):
                        seen_files.add(full_p.lower())
                        parsed = parse_lnk_file(full_p)
                        if parsed:
                            results.append(parsed)
                        if len(results) >= limit:
                            break
        except Exception:
            continue
        if len(results) >= limit:
            break

    return {
        "total_parsed": len(results),
        "items": results,
    }


def print_lnk_artifacts(lnk_data):
    """Prints a console summary of collected LNK artifacts."""
    print("Windows Shortcut (.LNK) & JumpList Artifacts")
    print("--------------------------------------------")
    items = lnk_data.get("items", [])
    if not items:
        print("  No .lnk files found in Recent directories.")
        return

    print(f"  Parsed Shortcuts: {len(items)}")
    for item in items[:8]:
        print(f"  {item['lnk_filename']:<30} -> {item['target_path']}")
        print(f"      Drive: {item['drive_type']} | Serial: {item['volume_serial']} | Target Size: {item['target_file_size']}B")
        print(f"      Target Modified: {item['target_modified']} | Shortcut Mtime: {item['lnk_timestamp']}")
    print()
