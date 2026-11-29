"""
webapp/backend/demo_data.py
Synthetic but realistic evidence set so the web app can be demonstrated on any
OS (the real collectors are Windows-only). All hosts/IPs use reserved
documentation ranges (RFC 5737) and the "encoded" PowerShell is harmless text.

Scenario: after-hours insider data theft.
  02:10  burst of failed logons, then a successful one
  02:31  new local account + added to Administrators, service + task installed
  02:57  USB drive connected
  03:00  sensitive files opened, rclone + cloud upload sites visited
  03:20  files deleted, security log cleared
"""

from datetime import datetime, timedelta


def _t(base, minutes):
    return (base + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def build_demo_evidence(now=None):
    now = now or datetime.now()
    base = (now - timedelta(days=2)).replace(hour=2, minute=0, second=0, microsecond=0)
    T = lambda m: _t(base, m)

    return {
        "system-info": {
            "Computer Name": "FIN-WS-042", "Windows Version": "Windows-10-10.0.19045-SP0", "OS Release": "10",
            "OS Version Detail": "10.0.19045", "Machine Architecture": "AMD64", "Current User": "j.mercer",
            "Report Generated": now.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "event-logs": [
            {"event_id": 6005, "description": "System Startup", "time_generated": T(-300), "source": "EventLog"},
            {"event_id": 4624, "description": "Successful Login", "time_generated": T(-120), "source": "Security"},
            {"event_id": 4625, "description": "Failed Login", "time_generated": T(10), "source": "Security"},
            {"event_id": 4625, "description": "Failed Login", "time_generated": T(12), "source": "Security"},
            {"event_id": 4625, "description": "Failed Login", "time_generated": T(14), "source": "Security"},
            {"event_id": 4624, "description": "Successful Login", "time_generated": T(16), "source": "Security"},
            {"event_id": 4720, "description": "User Account Created", "time_generated": T(31), "source": "Security"},
            {"event_id": 4732, "description": "Member Added to Security-Enabled Local Group", "time_generated": T(32), "source": "Security"},
            {"event_id": 7045, "description": "Service Installed", "time_generated": T(40), "source": "Service Control Manager"},
            {"event_id": 4698, "description": "Scheduled Task Created", "time_generated": T(44), "source": "Security"},
            {"event_id": 1102, "description": "Audit Log Cleared", "time_generated": T(85), "source": "Microsoft-Windows-Eventlog"},
            {"event_id": 6006, "description": "System Shutdown", "time_generated": T(140), "source": "EventLog"},
        ],
        "usb-history": [
            {"device_name": "SanDisk Ultra USB Device", "vendor": "SanDisk", "serial_instance": "4C530001230912115154&0", "last_connected": T(57)},
            {"device_name": "Logitech USB Receiver", "vendor": "Logitech", "serial_instance": "5&2a1b3c4d&0&2", "last_connected": T(-4000)},
        ],
        "browser-history": {
            "Chrome": [
                {"visit_time": T(-200), "url": "https://intranet.example.corp/finance/dashboard", "title": "Finance Dashboard"},
                {"visit_time": T(62), "url": "https://drive.google.com/drive/my-drive", "title": "My Drive"},
                {"visit_time": T(64), "url": "https://mega.nz/start", "title": "MEGA"},
                {"visit_time": T(67), "url": "https://github.com/rclone/rclone/releases/download/v1.66.0/rclone-v1.66.0-windows-amd64.zip", "title": "rclone download"},
                {"visit_time": T(71), "url": "https://wetransfer.com/", "title": "WeTransfer"},
            ],
            "Edge": [
                {"visit_time": T(75), "url": "https://pastebin.com/u/anonymous", "title": "Pastebin"},
            ],
        },
        "recent-files": [
            {"shortcut_name": "Q3_Financials_CONFIDENTIAL.xlsx.lnk", "target_path": "C:\\Finance\\Q3_Financials_CONFIDENTIAL.xlsx", "accessed_time": T(60)},
            {"shortcut_name": "employee_salaries_2026.xlsx.lnk", "target_path": "C:\\HR\\employee_salaries_2026.xlsx", "accessed_time": T(61)},
            {"shortcut_name": "vault.kdbx.lnk", "target_path": "C:\\Users\\j.mercer\\Documents\\vault.kdbx", "accessed_time": T(63)},
            {"shortcut_name": "lunch-menu.pdf.lnk", "target_path": "C:\\Users\\j.mercer\\Documents\\lunch-menu.pdf", "accessed_time": T(-180)},
        ],
        "recycle-bin": [
            {"original_path": f"C:\\Users\\j.mercer\\Desktop\\{n}", "file_size": s, "deleted_time": T(80 + i), "index_file": f"$I{i:04d}"}
            for i, (n, s) in enumerate([("Q3_Financials_CONFIDENTIAL_copy.xlsx", 482113), ("salaries_export.csv", 91220),
                                        ("rclone-v1.66.0-windows-amd64.zip", 18400222), ("notes.txt", 812), ("staging.7z", 22010345)])
        ],
        "network-connections": [
            {"proto": "TCP", "local_addr": "10.0.4.42:50211", "remote_addr": "203.0.113.77:4444", "status": "ESTABLISHED", "pid": 4412, "process_name": "svchost.exe"},
            {"proto": "TCP", "local_addr": "10.0.4.42:50340", "remote_addr": "198.51.100.23:443", "status": "ESTABLISHED", "pid": 7120, "process_name": "rclone.exe"},
            {"proto": "TCP", "local_addr": "10.0.4.42:50122", "remote_addr": "192.0.2.10:443", "status": "ESTABLISHED", "pid": 3320, "process_name": "chrome.exe"},
            {"proto": "TCP", "local_addr": "10.0.4.42:49820", "remote_addr": "10.0.0.5:445", "status": "ESTABLISHED", "pid": 4, "process_name": "System"},
            {"proto": "TCP", "local_addr": "0.0.0.0:135", "remote_addr": "", "status": "LISTEN", "pid": 1040, "process_name": "svchost.exe"},
        ],
        "running-processes": [
            {"pid": 4, "name": "System", "exe": "Unknown", "username": "SYSTEM", "started": T(-300), "cmdline": ""},
            {"pid": 1040, "name": "svchost.exe", "exe": "C:\\Windows\\System32\\svchost.exe", "username": "SYSTEM", "started": T(-299), "cmdline": "svchost.exe -k RPCSS"},
            {"pid": 2288, "name": "explorer.exe", "exe": "C:\\Windows\\explorer.exe", "username": "FIN-WS-042\\j.mercer", "started": T(16), "cmdline": "C:\\Windows\\Explorer.EXE"},
            {"pid": 3320, "name": "chrome.exe", "exe": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "username": "FIN-WS-042\\j.mercer", "started": T(55), "cmdline": "chrome.exe --profile-directory=Default"},
            {"pid": 4412, "name": "svchost.exe", "exe": "C:\\Users\\Public\\svchost.exe", "username": "SYSTEM", "started": T(42), "cmdline": "C:\\Users\\Public\\svchost.exe"},
            {"pid": 5150, "name": "powershell.exe", "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "username": "FIN-WS-042\\j.mercer", "started": T(41),
             "cmdline": "powershell.exe -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAZABlAG0AbwAgAHAAYQB5AGwAbwBhAGQAIgA="},
            {"pid": 7120, "name": "rclone.exe", "exe": "C:\\Users\\j.mercer\\Downloads\\rclone\\rclone.exe", "username": "FIN-WS-042\\j.mercer", "started": T(72), "cmdline": "rclone.exe copy E:\\ mega:backup --transfers 8"},
        ],
        "dns-cache": [
            {"hostname": "mega.nz", "record_type": "A", "ttl": "300", "data": "198.51.100.23"},
            {"hostname": "wetransfer.com", "record_type": "A", "ttl": "120", "data": "192.0.2.55"},
            {"hostname": "pastebin.com", "record_type": "A", "ttl": "200", "data": "192.0.2.80"},
            {"hostname": "xk3j9q2vbn7ptz4w.top", "record_type": "A", "ttl": "60", "data": "203.0.113.77"},
            {"hostname": "intranet.example.corp", "record_type": "A", "ttl": "900", "data": "10.0.0.20"},
            {"hostname": "www.microsoft.com", "record_type": "CNAME", "ttl": "3600", "data": "e13678.dscb.akamaiedge.net"},
        ],
        "autoruns": [
            {"source": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "OneDrive", "command": "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background"},
            {"source": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "WindowsUpdateHelper", "command": "C:\\Users\\Public\\svchost.exe"},
            {"source": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "SecurityHealth", "command": "C:\\Windows\\system32\\SecurityHealthSystray.exe"},
        ],
        "scheduled-tasks": [
            {"task_name": "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "status": "Ready", "next_run_time": "N/A", "last_run_time": "N/A", "last_result": "0", "author": "Microsoft Corporation", "run_as": "SYSTEM"},
            {"task_name": "\\SystemHealthSync", "status": "Ready", "next_run_time": T(1500), "last_run_time": T(46), "last_result": "0", "author": "svc_backup$", "run_as": "SYSTEM"},
        ],
        "installed-programs": [
            {"name": "Google Chrome", "version": "124.0", "publisher": "Google LLC", "install_date": "2025-11-02"},
            {"name": "Microsoft Office Professional Plus 2021", "version": "16.0", "publisher": "Microsoft Corporation", "install_date": "2025-09-14"},
            {"name": "7-Zip 23.01 (x64)", "version": "23.01", "publisher": "Igor Pavlov", "install_date": "2026-01-20"},
            {"name": "AnyDesk", "version": "8.0.9", "publisher": "philandro Software GmbH", "install_date": base.strftime("%Y-%m-%d")},
        ],
        "prefetch": [
            {"program": "POWERSHELL.EXE", "hash": "A8FDBA9E", "first_run": T(41), "last_run": T(41), "file": "POWERSHELL.EXE-A8FDBA9E.pf"},
            {"program": "RCLONE.EXE", "hash": "3C1F6B02", "first_run": T(72), "last_run": T(75), "file": "RCLONE.EXE-3C1F6B02.pf"},
            {"program": "7ZG.EXE", "hash": "99B0A1C3", "first_run": T(70), "last_run": T(70), "file": "7ZG.EXE-99B0A1C3.pf"},
            {"program": "CHROME.EXE", "hash": "FA2210AA", "first_run": T(-200), "last_run": T(75), "file": "CHROME.EXE-FA2210AA.pf"},
        ],
        "powershell-history": {
            "files_scanned": 1,
            "total_commands": 4,
            "suspicious_count": 2,
            "entries": [
                {"user": "j.mercer", "line_number": 1, "command": "whoami /all", "last_modified": T(20), "is_suspicious": True, "reasons": ["Discovery: System / domain enumeration"]},
                {"user": "j.mercer", "line_number": 2, "command": "Set-MpPreference -DisableRealtimeMonitoring $true", "last_modified": T(25), "is_suspicious": True, "reasons": ["Defense Evasion: Antivirus disabled"]},
                {"user": "j.mercer", "line_number": 3, "command": "vssadmin delete shadows /all /quiet", "last_modified": T(28), "is_suspicious": True, "reasons": ["Impact: Volume Shadow Copy deletion"]},
                {"user": "j.mercer", "line_number": 4, "command": "Get-ChildItem -Path D:\\Confidential\\", "last_modified": T(60), "is_suspicious": False, "reasons": []},
            ],
            "suspicious": [
                {"user": "j.mercer", "command": "Set-MpPreference -DisableRealtimeMonitoring $true", "reasons": ["Defense Evasion: Antivirus disabled"], "timestamp": T(25)},
                {"user": "j.mercer", "command": "vssadmin delete shadows /all /quiet", "reasons": ["Impact: Volume Shadow Copy deletion"], "timestamp": T(28)},
            ]
        },
        "file-carver": {
            "target": "Windows $Recycle.Bin",
            "carved_files": [
                {"name": "carved_PE_Executable_0004A200.exe", "type": "PE Executable", "description": "Windows Portable Executable (EXE/DLL)", "offset": 303616, "size_bytes": 145408, "sha256": "4a7b51e031a0e190d6350f0e74b3f81e8271e21b01fb542a27ff4792019dfd23", "saved_path": None},
                {"name": "carved_PDF_001B3000.pdf", "type": "PDF", "description": "Adobe Portable Document Format", "offset": 1781760, "size_bytes": 284910, "sha256": "893c72b15320deea9825bcf82e917d079313ea515d681283fa6f4a3bc68a6493", "saved_path": None}
            ],
            "recycle_bin_recovered": [
                {"index_file": "$I48A92.pdf", "original_path": "C:\\Users\\j.mercer\\Documents\\Q3_Financial_Salaries_Confidential.pdf", "original_size_bytes": 284910, "deleted_timestamp": T(80), "recoverable": True, "data_file_path": "$R48A92.pdf"}
            ],
            "total_recovered": 3
        },
        "lnk-files": {
            "total_parsed": 2,
            "items": [
                {"lnk_filename": "Q3_Salaries.lnk", "lnk_path": "C:\\Users\\j.mercer\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\Q3_Salaries.lnk", "lnk_timestamp": T(65), "target_path": "E:\\Confidential\\Q3_Financial_Salaries_Confidential.pdf", "target_file_size": 284910, "target_created": T(60), "target_modified": T(60), "target_accessed": T(65), "drive_type": "DRIVE_REMOVABLE (USB/Floppy)", "volume_serial": "A4C2E910"},
                {"lnk_filename": "svchost.lnk", "lnk_path": "C:\\Users\\j.mercer\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\svchost.lnk", "lnk_timestamp": T(30), "target_path": "C:\\Users\\Public\\svchost.exe", "target_file_size": 145408, "target_created": T(28), "target_modified": T(28), "target_accessed": T(30), "drive_type": "DRIVE_FIXED (Hard Disk/SSD)", "volume_serial": "8C194D22"}
            ]
        },
        "threat-scanner": {
            "scanned_count": 14,
            "total_hits": 2,
            "findings": [
                {"rule_id": "R003", "rule_name": "Ransomware_ShadowCopy_Tampering", "severity": "critical", "tactic": "Impact", "technique": "T1490", "source": "C:\\Users\\Public\\cleanup.bat", "description": "Ransomware recovery inhibition via Volume Shadow Copy deletion", "matched_snippet": "vssadmin.exe delete shadows /all /quiet"},
                {"rule_id": "R006", "rule_name": "DefenseEvasion_AMSI_Bypass", "severity": "high", "tactic": "Defense Evasion", "technique": "T1562.001", "source": "C:\\Users\\Public\\run.ps1", "description": "AMSI memory patch / scan bypass artifact", "matched_snippet": "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"}
            ]
        }
    }
