"""
powershell_history.py
Collects and analyzes Windows PowerShell PSReadLine console history across user profiles.
Identifies executed command lines, reconnaissance activities, download cradles, and defense evasion.
"""

import glob
import os
import re
from datetime import datetime

SUSPICIOUS_PATTERNS = [
    (r"(?i)(Invoke-Expression|IEX\b)", "Execution: Dynamic code execution (IEX)"),
    (r"(?i)(DownloadString|DownloadFile|Net\.WebClient)", "Command and Control: Remote file download cradle"),
    (r"(?i)(-enc\b|-encodedcommand\b)", "Defense Evasion: Base64-encoded command execution"),
    (r"(?i)(Set-MpPreference\s+-DisableRealtimeMonitoring)", "Defense Evasion: Antivirus disabled"),
    (r"(?i)(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete)", "Impact: Volume Shadow Copy deletion"),
    (r"(?i)(reg\s+save\s+hklm\\(sam|system|security))", "Credential Access: Registry hive dumping"),
    (r"(?i)(mimikatz|sekurlsa|safetykatz|rubeus)", "Credential Access: Credential-dumping tool execution"),
    (r"(?i)(net\s+user\s+/add|net\s+localgroup\s+administrators\s+.*add)", "Persistence: Local account creation/escalation"),
    (r"(?i)(whoami\s+/all|nltest\s+/dclist:|dsquery\b)", "Discovery: System / domain enumeration"),
    (r"(?i)(certutil(\.exe)?\s+(-urlcache|-decode|-f))", "Defense Evasion: CertUtil file transfer/decoding"),
    (r"(?i)(bitsadmin(\.exe)?\s+/transfer)", "Persistence: BITS job transfer"),
    (r"(?i)(powershell.*-nop.*-w\s+hidden)", "Defense Evasion: Hidden window PowerShell process"),
    (r"(?i)(Clear-EventLog|wevtutil(\.exe)?\s+cl)", "Defense Evasion: Event log clearing"),
    (r"(?i)(New-Object\s+IO\.MemoryStream|\[Convert\]::FromBase64String)", "Defense Evasion: In-memory stream/decoding"),
]


def get_powershell_history(max_lines_per_user=500):
    """
    Scans for ConsoleHost_history.txt in the current and all detectable user profiles.
    Returns structured history entries and flagged suspicious activities.
    """
    history_entries = []
    suspicious_findings = []

    # Paths to search
    candidate_paths = []

    # 1. Current user APPDATA
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidate_paths.append(
            os.path.join(appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
        )

    # 2. Search across C:\Users\*\AppData\Roaming\...
    system_drive = os.environ.get("SystemDrive", "C:")
    users_glob = os.path.join(system_drive, "\\Users", "*", "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
    candidate_paths.extend(glob.glob(users_glob))

    # Deduplicate paths
    seen_paths = set()
    unique_paths = []
    for p in candidate_paths:
        norm = os.path.normpath(p).lower()
        if norm not in seen_paths and os.path.isfile(p):
            seen_paths.add(norm)
            unique_paths.append(p)

    for file_path in unique_paths:
        user_name = "Unknown"
        parts = file_path.split(os.sep)
        for i, part in enumerate(parts):
            if part.lower() == "users" and i + 1 < len(parts):
                user_name = parts[i + 1]
                break

        try:
            mod_time = datetime.fromtimestamp(os.path.getmtime(file_path)).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            mod_time = "Unknown"

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = [line.strip() for line in f if line.strip()]

            # Keep latest lines up to max_lines_per_user
            recent_lines = lines[-max_lines_per_user:] if len(lines) > max_lines_per_user else lines

            for idx, cmd in enumerate(recent_lines, start=1):
                flagged_reasons = []
                for pattern, reason in SUSPICIOUS_PATTERNS:
                    if re.search(pattern, cmd):
                        flagged_reasons.append(reason)

                entry = {
                    "user": user_name,
                    "line_number": idx,
                    "command": cmd,
                    "last_modified": mod_time,
                    "is_suspicious": len(flagged_reasons) > 0,
                    "reasons": flagged_reasons,
                }
                history_entries.append(entry)

                if flagged_reasons:
                    suspicious_findings.append({
                        "user": user_name,
                        "command": cmd,
                        "reasons": flagged_reasons,
                        "timestamp": mod_time,
                    })
        except Exception:
            continue

    return {
        "files_scanned": len(unique_paths),
        "total_commands": len(history_entries),
        "suspicious_count": len(suspicious_findings),
        "entries": history_entries,
        "suspicious": suspicious_findings,
    }


def print_powershell_history(history_data):
    """Prints a console summary of collected PowerShell history."""
    print("PowerShell History")
    print("------------------")
    if not history_data or history_data.get("total_commands", 0) == 0:
        print("  No PowerShell history files located or file was empty.")
        return

    print(f"  Files scanned : {history_data.get('files_scanned', 0)}")
    print(f"  Total commands: {history_data.get('total_commands', 0)}")
    print(f"  Suspicious    : {history_data.get('suspicious_count', 0)}")

    suspicious = history_data.get("suspicious", [])
    if suspicious:
        print("\n  [!] Suspicious Commands Detected:")
        for item in suspicious[:10]:
            print(f"    [{item['user']}] {item['command'][:80]}")
            for r in item["reasons"]:
                print(f"        -> {r}")
    else:
        print("  Latest commands:")
        for entry in history_data.get("entries", [])[-5:]:
            print(f"    [{entry['user']}] {entry['command'][:80]}")
    print()
