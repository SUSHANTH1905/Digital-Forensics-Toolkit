"""
file_carver.py
Forensic File Carver and Data Recovery Engine.
Recovers deleted and unallocated files (PDF, JPEG, PNG, ZIP/Office, SQLite, PE executables)
based on magic byte headers and footers from disk images, memory dumps, or slack files.
Also parses Windows $Recycle.Bin index files ($I) to reconstruct original names and dates.
"""

import hashlib
import os
import struct
from datetime import datetime

# File signatures: (header_bytes, footer_bytes, max_bytes, ext, description)
FILE_SIGNATURES = [
    {
        "type": "JPEG",
        "header": b"\xFF\xD8\xFF",
        "footer": b"\xFF\xD9",
        "max_size": 25 * 1024 * 1024,
        "extension": ".jpg",
        "description": "JPEG Image",
    },
    {
        "type": "PNG",
        "header": b"\x89PNG\r\n\x1a\n",
        "footer": b"IEND\xaeB`\x82",
        "max_size": 30 * 1024 * 1024,
        "extension": ".png",
        "description": "Portable Network Graphics",
    },
    {
        "type": "PDF",
        "header": b"%PDF-",
        "footer": b"%%EOF",
        "max_size": 60 * 1024 * 1024,
        "extension": ".pdf",
        "description": "Adobe Portable Document Format",
    },
    {
        "type": "ZIP/Office",
        "header": b"PK\x03\x04",
        "footer": b"PK\x05\x06",
        "max_size": 80 * 1024 * 1024,
        "extension": ".zip",
        "description": "ZIP Archive / MS Office (docx/xlsx/pptx)",
    },
    {
        "type": "SQLite",
        "header": b"SQLite format 3\x00",
        "footer": None,
        "max_size": 40 * 1024 * 1024,
        "extension": ".sqlite",
        "description": "SQLite 3 Database",
    },
    {
        "type": "7-Zip",
        "header": b"7z\xBC\xAF\x27\x1C",
        "footer": None,
        "max_size": 80 * 1024 * 1024,
        "extension": ".7z",
        "description": "7-Zip Compressed Archive",
    },
    {
        "type": "PE Executable",
        "header": b"MZ",
        "footer": None,
        "max_size": 50 * 1024 * 1024,
        "extension": ".exe",
        "description": "Windows Portable Executable (EXE/DLL)",
    },
]


def carve_file_stream(stream_bytes, output_dir=None, max_matches_per_type=20):
    """
    Carves files from a raw binary stream or buffer based on magic headers.
    Returns a list of metadata for recovered/carved files.
    """
    carved_files = []
    stream_len = len(stream_bytes)
    if stream_len == 0:
        return carved_files

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    for sig in FILE_SIGNATURES:
        hdr = sig["header"]
        ftr = sig["footer"]
        max_sz = sig["max_size"]
        matches_found = 0

        pos = 0
        while pos < stream_len and matches_found < max_matches_per_type:
            idx = stream_bytes.find(hdr, pos)
            if idx == -1:
                break

            # If header is MZ, verify PE header offset at 0x3C to avoid false positives on arbitrary 'MZ'
            if sig["type"] == "PE Executable":
                if idx + 0x40 > stream_len:
                    pos = idx + 2
                    continue
                pe_offset = struct.unpack_from("<I", stream_bytes, idx + 0x3C)[0]
                if pe_offset > 1024 or idx + pe_offset + 4 > stream_len or stream_bytes[idx + pe_offset:idx + pe_offset + 4] != b"PE\x00\x00":
                    pos = idx + 2
                    continue

            carved_len = 0
            if ftr:
                end_idx = stream_bytes.find(ftr, idx + len(hdr), min(idx + max_sz, stream_len))
                if end_idx != -1:
                    carved_len = (end_idx + len(ftr)) - idx
            else:
                # Fixed slice or estimate
                carved_len = min(max_sz, stream_len - idx)

            if 16 <= carved_len <= max_sz:
                extracted = stream_bytes[idx : idx + carved_len]
                sha256 = hashlib.sha256(extracted).hexdigest()
                carved_name = f"carved_{sig['type'].replace('/', '_')}_{idx:08X}{sig['extension']}"

                saved_path = None
                if output_dir:
                    out_path = os.path.join(output_dir, carved_name)
                    try:
                        with open(out_path, "wb") as f_out:
                            f_out.write(extracted)
                        saved_path = out_path
                    except Exception:
                        pass

                carved_files.append({
                    "name": carved_name,
                    "type": sig["type"],
                    "description": sig["description"],
                    "offset": idx,
                    "size_bytes": carved_len,
                    "sha256": sha256,
                    "saved_path": saved_path,
                })
                matches_found += 1
                pos = idx + carved_len
            else:
                pos = idx + len(hdr)

    return carved_files


def parse_recycle_bin_artifacts(recycle_dir=None):
    """
    Parses Windows $Recycle.Bin index files ($I) to reconstruct original file paths,
    file sizes, and deletion timestamps, mapping to their $R recovered counterparts.
    """
    recovered_items = []
    if not recycle_dir:
        # Search all drives for $Recycle.Bin
        drives = [f"{d}:\\" for d in "CDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.exists(f"{d}:\\")]
        rb_paths = [os.path.join(d, "$Recycle.Bin") for d in drives]
    else:
        rb_paths = [recycle_dir]

    for rb in rb_paths:
        if not os.path.isdir(rb):
            continue
        for root, _, files in os.walk(rb):
            for filename in files:
                if filename.startswith("$I") and len(filename) > 2:
                    i_path = os.path.join(root, filename)
                    r_path = os.path.join(root, "$R" + filename[2:])
                    try:
                        with open(i_path, "rb") as f:
                            data = f.read()

                        if len(data) >= 28:
                            # Windows 8 / 10 / 11 format: version (8B), file_size (8B), del_time (8B), name_len (4B), utf16 path
                            version = struct.unpack_from("<Q", data, 0)[0]
                            file_size = struct.unpack_from("<Q", data, 8)[0]
                            del_time_raw = struct.unpack_from("<Q", data, 16)[0]

                            del_str = "Unknown"
                            if del_time_raw > 0:
                                try:
                                    # Convert Windows FILETIME (100-nanosecond intervals since Jan 1, 1601)
                                    epoch_secs = (del_time_raw - 116444736000000000) / 10000000
                                    del_str = datetime.fromtimestamp(epoch_secs).strftime("%Y-%m-%d %H:%M:%S")
                                except Exception:
                                    pass

                            orig_path = "Unknown"
                            if version == 2 and len(data) >= 28:
                                name_bytes = data[28:]
                                orig_path = name_bytes.decode("utf-16-le", errors="ignore").rstrip("\x00")
                            elif len(data) >= 24:
                                name_bytes = data[24:]
                                orig_path = name_bytes.decode("utf-16-le", errors="ignore").rstrip("\x00")

                            has_r_file = os.path.exists(r_path)
                            recovered_items.append({
                                "index_file": filename,
                                "original_path": orig_path,
                                "original_size_bytes": file_size,
                                "deleted_timestamp": del_str,
                                "recoverable": has_r_file,
                                "data_file_path": r_path if has_r_file else None,
                            })
                    except Exception:
                        continue

    return recovered_items


def run_file_recovery(target_path=None, output_dir=None):
    """
    Main collector wrapper: scans target file/folder or Recycle Bin for recoverable items.
    """
    results = {
        "target": target_path or "Windows $Recycle.Bin & Temp",
        "carved_files": [],
        "recycle_bin_recovered": [],
        "total_recovered": 0,
    }

    # 1. Parse Recycle Bin $I/$R pairs
    rb_items = parse_recycle_bin_artifacts()
    results["recycle_bin_recovered"] = rb_items

    # 2. If a specific target file is passed (e.g. evidence disk/memory dump or temp folder)
    if target_path and os.path.isfile(target_path):
        try:
            with open(target_path, "rb") as f:
                content = f.read(50 * 1024 * 1024)  # Read up to 50MB
            carved = carve_file_stream(content, output_dir=output_dir)
            results["carved_files"] = carved
        except Exception:
            pass

    results["total_recovered"] = len(results["carved_files"]) + len(results["recycle_bin_recovered"])
    return results


def print_file_recovery(recovery_data):
    """Prints a console summary of file recovery and carving results."""
    print("Forensic File Recovery & Data Carver")
    print("-------------------------------------")
    rb_items = recovery_data.get("recycle_bin_recovered", [])
    carved = recovery_data.get("carved_files", [])

    print(f"  Recycle Bin Recoverable Files: {len(rb_items)}")
    for item in rb_items[:5]:
        status = "[RECOVERABLE]" if item["recoverable"] else "[METADATA ONLY]"
        print(f"    {status} {item['original_path']} ({item['original_size_bytes']} bytes, deleted {item['deleted_timestamp']})")

    if carved:
        print(f"  Carved File Headers: {len(carved)}")
        for c in carved[:5]:
            print(f"    Carved {c['type']}: {c['name']} (Offset: 0x{c['offset']:08X}, {c['size_bytes']} bytes)")
    print()
