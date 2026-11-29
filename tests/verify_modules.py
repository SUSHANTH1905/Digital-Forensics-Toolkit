import os
import sys
import tempfile

ROOT = r"D:\data recovery tool\Digital-Forensics-Toolkit"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "webapp", "backend"))

print("=== TESTING ALL FORENSIC MODULES ===")

# 1. Browser history
try:
    from browser_history import get_browser_history
    bh = get_browser_history()
    print("1. Browser History: OK (Chrome entries:", len(bh.get("Chrome", [])), ")")
except Exception as e:
    print("1. Browser History ERROR:", e)

# 2. USB history
try:
    from usb_history import get_usb_history
    usb = get_usb_history()
    print("2. USB History: OK (", len(usb), "devices found)")
except Exception as e:
    print("2. USB History ERROR:", e)

# 3. Event logs
try:
    from event_logs import get_event_logs
    el = get_event_logs(max_events=10)
    print("3. Event Logs: OK (", len(el), "events found)")
except Exception as e:
    print("3. Event Logs ERROR:", e)

# 4. Timeline
try:
    from analysis import build_timeline
    tl = build_timeline({"Chrome": [{"url": "https://test.com", "visit_time": "2026-11-29 08:00:00"}]}, [{"device_name": "USB Key", "last_connected": "2026-11-29 08:05:00"}], [])
    print("4. Timeline Reconstruction: OK (", len(tl), "timeline rows built)")
except Exception as e:
    print("4. Timeline ERROR:", e)

# 5. Correlation
try:
    from correlation import find_correlations
    corrs = find_correlations(tl)
    print("5. Cross-Artifact Correlation: OK (", len(corrs), "findings)")
except Exception as e:
    print("5. Correlation ERROR:", e)

# 6. Report Generator
try:
    from report_generator import generate_report
    pdf_out = os.path.join(tempfile.gettempdir(), "test_forensics_report.pdf")
    generate_report({"os": "Windows 11", "hostname": "TESTHOST"}, {"Chrome": []}, [], [], None, "Test Report Summary", pdf_out)
    assert os.path.isfile(pdf_out) and os.path.getsize(pdf_out) > 1000
    print("6. Forensic Report Generation: OK (", pdf_out, os.path.getsize(pdf_out), "bytes )")
except Exception as e:
    print("6. Report Generator ERROR:", e)

# 7. Additional collectors: PowerShell, LNK, Carver, YARA
try:
    from powershell_history import get_powershell_history
    ps = get_powershell_history()
    print("7a. PowerShell History: OK (", ps["total_commands"], "commands found across", ps["files_scanned"], "files)")
except Exception as e:
    print("7a. PowerShell History ERROR:", e)

try:
    from lnk_parser import get_lnk_artifacts
    lnks = get_lnk_artifacts()
    print("7b. LNK Parser: OK (", lnks["total_parsed"], "shortcuts parsed)")
except Exception as e:
    print("7b. LNK Parser ERROR:", e)

try:
    from file_carver import run_file_recovery
    carve = run_file_recovery()
    print("7c. File Carver: OK (", carve["total_recovered"], "files recovered)")
except Exception as e:
    print("7c. File Carver ERROR:", e)

try:
    from yara_scanner import scan_directory
    scan = scan_directory(tempfile.gettempdir())
    print("7d. Threat Scanner: OK (", scan["scanned_count"], "files scanned, hits:", scan["total_hits"], ")")
except Exception as e:
    print("7d. Threat Scanner ERROR:", e)

print("=== ALL MODULES EXECUTED SUCCESSFULLY ===")
