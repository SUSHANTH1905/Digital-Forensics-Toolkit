"""
tests/test_toolkit.py
Automated tests for the toolkit's logic modules - the parts that don't
require a live Windows machine to verify. Windows-only collectors
(browser_history, usb_history, event_logs, recycle_bin, etc.) are exercised
separately in benchmark.py against whatever the current machine returns,
since their correctness depends on OS-specific data we can't fabricate
reliably in a unit test.

What IS tested here, with synthetic/controlled input:
  - hash_generator: correctness against a known file with a known hash
  - analysis.build_timeline: correct merging and chronological sort
  - analysis.flag_suspicious: odd-hour and failed-login-cluster detection
  - correlation.find_correlations: all four correlation rules
  - baseline: snapshot diffing correctly identifies added/removed items
  - chain_of_custody: hash recording and report verification round-trip

Run with:
    python -m pytest tests/test_toolkit.py -v
or, without pytest installed:
    python tests/test_toolkit.py
"""

import hashlib
import os
import sys
import tempfile
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hash_generator import hash_file
from analysis import build_timeline, flag_suspicious
from correlation import find_correlations
from baseline import build_snapshot, save_baseline, compare_to_baseline
from chain_of_custody import record_collection, record_report_generated, verify_report, load_log


# --------------------------------------------------------------------- hash

def test_hash_file_known_value():
    content = b"forensics toolkit test content"
    expected_md5 = hashlib.md5(content).hexdigest()
    expected_sha256 = hashlib.sha256(content).hexdigest()

    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(content)
        path = f.name

    try:
        result = hash_file(path)
        assert result is not None
        assert result["md5"] == expected_md5
        assert result["sha256"] == expected_sha256
        assert result["size_bytes"] == len(content)
    finally:
        os.remove(path)


def test_hash_file_missing_returns_none():
    assert hash_file("/nonexistent/path/does_not_exist.xyz") is None


# ----------------------------------------------------------------- timeline

def test_build_timeline_merges_and_sorts():
    browser_history = {
        "Chrome": [{"url": "https://a.com", "visit_time": "2026-07-20 10:00:00"}],
    }
    usb_devices = [
        {"device_name": "Drive", "vendor": "X", "last_connected": "2026-07-20 12:00:00"}
    ]
    event_logs = [
        {"event_id": 4624, "description": "Successful Login", "time_generated": "2026-07-20 08:00:00"}
    ]

    timeline = build_timeline(browser_history, usb_devices, event_logs)
    assert len(timeline) == 3
    # newest first
    assert timeline[0]["category"] == "USB"
    assert timeline[1]["category"] == "Browser (Chrome)"
    assert timeline[2]["category"] == "Event Log"


def test_build_timeline_drops_unparseable_timestamps():
    browser_history = {"Chrome": [{"url": "https://a.com", "visit_time": "not-a-date"}]}
    timeline = build_timeline(browser_history=browser_history)
    assert timeline == []


# ------------------------------------------------------------- flag_suspicious

def test_flag_suspicious_detects_odd_hour():
    events = [{"event_id": 6005, "description": "System Startup", "time_generated": "2026-07-20 03:00:00"}]
    flags = flag_suspicious(event_logs=events)
    assert any("Odd-hour" in f for f in flags)


def test_flag_suspicious_detects_failed_login_cluster():
    events = [
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 14:00:00"},
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 14:02:00"},
        {"event_id": 4625, "description": "Failed Login", "time_generated": "2026-07-20 14:04:00"},
    ]
    flags = flag_suspicious(event_logs=events)
    assert any("Failed login cluster" in f for f in flags)


def test_flag_suspicious_detects_unrecognized_usb_vendor():
    devices = [{"device_name": "Unknown Drive", "vendor": "SketchyVendor", "last_connected": "2026-07-20 14:00:00"}]
    flags = flag_suspicious(usb_devices=devices, known_usb_vendors=["SanDisk", "Kingston"])
    assert any("Unrecognized USB vendor" in f for f in flags)


def test_flag_suspicious_no_flags_on_clean_data():
    events = [{"event_id": 6005, "description": "System Startup", "time_generated": "2026-07-20 14:00:00"}]
    flags = flag_suspicious(event_logs=events)
    assert flags == []


# ------------------------------------------------------------------ correlation

def _row(time_str, category, detail):
    return {
        "time": datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S"),
        "time_str": time_str,
        "category": category,
        "detail": detail,
    }


def test_correlation_usb_followed_by_browser():
    timeline = [
        _row("2026-06-25 04:57:23", "USB", "Test Drive (Vendor)"),
        _row("2026-06-25 05:02:00", "Browser (Chrome)", "https://example.com"),
    ]
    findings = find_correlations(timeline)
    patterns = [f["pattern"] for f in findings]
    assert "USB followed by file/browser activity" in patterns


def test_correlation_file_transfer_site_near_usb():
    timeline = [
        _row("2026-06-25 04:57:23", "USB", "Test Drive (Vendor)"),
        _row("2026-06-25 05:02:00", "Browser (Chrome)", "https://drive.google.com/drive/folders/xyz"),
    ]
    findings = find_correlations(timeline)
    patterns = [f["pattern"] for f in findings]
    assert "File-transfer site visit near USB activity" in patterns


def test_correlation_usb_followed_by_deletion():
    timeline = [
        _row("2026-06-25 04:57:23", "USB", "Test Drive (Vendor)"),
        _row("2026-06-25 05:05:00", "Recycle Bin", "Deleted: C:\\file.docx"),
    ]
    findings = find_correlations(timeline)
    patterns = [f["pattern"] for f in findings]
    assert "USB activity followed by file deletion" in patterns


def test_correlation_failed_then_successful_login():
    timeline = [
        _row("2026-07-20 02:10:00", "Event Log", "4625 - Failed Login"),
        _row("2026-07-20 02:15:00", "Event Log", "4624 - Successful Login"),
    ]
    findings = find_correlations(timeline)
    patterns = [f["pattern"] for f in findings]
    assert "Failed login(s) followed by a successful login" in patterns


def test_correlation_no_findings_on_unrelated_events():
    timeline = [
        _row("2026-07-20 02:10:00", "Event Log", "6005 - System Startup"),
        _row("2026-07-21 02:10:00", "Event Log", "6006 - System Shutdown"),
    ]
    findings = find_correlations(timeline)
    assert findings == []


# --------------------------------------------------------------------- baseline

def test_baseline_diff_detects_added_and_removed():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "baseline.json")

        snap1 = build_snapshot(
            installed_programs=[{"name": "Firefox"}, {"name": "VLC"}],
            usb_devices=[{"device_name": "SanDisk", "vendor": "SanDisk"}],
        )
        save_baseline(snap1, path)

        snap2 = build_snapshot(
            installed_programs=[{"name": "Firefox"}, {"name": "Suspicious Tool"}],
            usb_devices=[{"device_name": "SanDisk", "vendor": "SanDisk"}],
        )
        diff = compare_to_baseline(snap2, path)

        assert "Suspicious Tool" in diff["installed_programs"]["added"]
        assert "VLC" in diff["installed_programs"]["removed"]
        assert diff["usb_devices"]["added"] == []
        assert diff["usb_devices"]["removed"] == []


def test_baseline_no_prior_baseline():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "does_not_exist_yet.json")
        snap = build_snapshot(installed_programs=[{"name": "Firefox"}])
        diff = compare_to_baseline(snap, path)
        assert diff["baseline_captured_at"] is None
        assert "Firefox" in diff["installed_programs"]["added"]


# ---------------------------------------------------------- chain of custody

def test_chain_of_custody_record_and_hash_consistency():
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "custody.json")
        data = [{"url": "https://example.com", "visit_time": "2026-07-20 10:00:00"}]

        entry = record_collection("Browser History", data, path=log_path)
        log = load_log(log_path)

        assert len(log) == 1
        assert log[0]["sha256"] == entry["sha256"]
        assert log[0]["artifact"] == "Browser History"
        assert log[0]["item_count"] == 1


def test_chain_of_custody_report_verification_round_trip():
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "custody.json")
        report_path = os.path.join(tmp, "fake_report.pdf")

        with open(report_path, "wb") as f:
            f.write(b"%PDF-1.4 fake report content for testing")

        record_report_generated(report_path, custody_log_path=log_path)
        matched, message = verify_report(report_path, custody_log_path=log_path)
        assert matched is True

        # tamper with the file and confirm verification now fails
        with open(report_path, "ab") as f:
            f.write(b"TAMPERED")
        matched, message = verify_report(report_path, custody_log_path=log_path)
        assert matched is False
        assert "MISMATCH" in message


# --------------------------------------------------------------------- advanced modules

def test_file_carver_carves_known_magic_headers():
    from file_carver import carve_file_stream
    # Construct a synthetic stream with JPEG and PDF
    jpeg_payload = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x01\x00`\x00`\x00\x00\xFF\xD9"
    pdf_payload = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    stream = b"GARBAGE_PADDING" + jpeg_payload + b"MORE_PADDING" + pdf_payload + b"TRAILING"
    carved = carve_file_stream(stream)
    assert len(carved) >= 2
    types = [c["type"] for c in carved]
    assert "JPEG" in types
    assert "PDF" in types


def test_yara_scanner_detects_threats():
    from yara_scanner import scan_buffer
    webshell_sample = b"<?php @eval(base64_decode($_POST['cmd'])); ?>"
    hits = scan_buffer(webshell_sample, source_label="test_webshell.php")
    assert len(hits) >= 1
    assert any(h["technique"] == "T1505.003" for h in hits)

    ransom_sample = b"cmd.exe /c vssadmin delete shadows /all /quiet"
    hits2 = scan_buffer(ransom_sample, source_label="cleanup.bat")
    assert any(h["technique"] == "T1490" for h in hits2)


def test_stix_bundle_export():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "webapp", "backend"))
    import intel
    case = {"id": 1, "name": "Test Case", "description": "Investigation"}
    dets = [
        {"title": "Test Finding", "severity": "high", "tactic": "Execution", "technique_id": "T1059.001", "description": "desc"}
    ]
    bundle = intel.export_stix_bundle(case, dets)
    assert bundle["type"] == "bundle"
    assert "id" in bundle
    assert any(obj["type"] == "report" for obj in bundle["objects"])
    assert any(obj["type"] == "attack-pattern" for obj in bundle["objects"])


if __name__ == "__main__":
    # allows running without pytest: python tests/test_toolkit.py
    test_functions = [
        obj for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    ]
    passed, failed = 0, 0
    for test_fn in test_functions:
        try:
            test_fn()
            print(f"PASS  {test_fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"FAIL  {test_fn.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"ERROR {test_fn.__name__}: {e}")
            failed += 1

    print(f"\n{passed} passed, {failed} failed out of {passed + failed}")
    sys.exit(1 if failed else 0)
