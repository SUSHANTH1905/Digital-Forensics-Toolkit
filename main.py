"""
main.py
Digital Forensics Toolkit - entry point.

Runs each collection module, prints a console summary, and generates a
PDF forensic report in reports/forensic_report.pdf.

Usage:
    python main.py
    python main.py --hash-file "C:\\path\\to\\evidence.zip"
    python main.py --evtx "C:\\path\\to\\exported.evtx"
"""

import argparse
import os
import sys
import time

from system_info import get_system_info, print_system_info
from browser_history import get_browser_history, print_browser_history
from usb_history import get_usb_history, print_usb_history
from event_logs import get_event_logs, print_event_logs
from hash_generator import hash_file, print_hash
from report_generator import generate_report
from recycle_bin import get_recycle_bin_items, print_recycle_bin_items
from recent_files import get_recent_files, print_recent_files
from network_connections import get_network_connections, print_network_connections
from installed_programs import get_installed_programs, print_installed_programs
from prefetch import get_prefetch_files, print_prefetch_files
from scheduled_tasks import get_scheduled_tasks, print_scheduled_tasks
from dns_cache import get_dns_cache, print_dns_cache
from autoruns import get_autorun_entries, print_autorun_entries
from process_list import get_running_processes, print_running_processes
from chain_of_custody import record_collection, record_report_generated, load_log
from analysis import build_timeline, flag_suspicious
from correlation import find_correlations
from ai_summary import generate_summary
from powershell_history import get_powershell_history, print_powershell_history
from lnk_parser import get_lnk_artifacts, print_lnk_artifacts
from file_carver import run_file_recovery, print_file_recovery
from yara_scanner import scan_directory, print_scan_results
import tempfile


BANNER = r"""
======================================================================
         DIGITAL FORENSICS & DATA RECOVERY TOOLKIT - CLI RUNNER
======================================================================
"""


def parse_args():
    parser = argparse.ArgumentParser(description="Digital Forensics & Incident Response Toolkit for Windows")
    parser.add_argument(
        "--hash-file",
        help="Path to a file to hash (MD5/SHA-256) for the report. Defaults to this script.",
        default=None,
    )
    parser.add_argument(
        "--evtx",
        help="Path to an exported .evtx file to parse offline instead of live logs.",
        default=None,
    )
    parser.add_argument(
        "--browser-limit",
        type=int,
        default=50,
        help="Max history entries to pull per browser (default 50).",
    )
    parser.add_argument(
        "--summary",
        default="",
        help="Free-text investigation summary to include in the report.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Print verbose item-by-item logs for every artifact collection step.",
    )
    return parser.parse_args()


def _step_log(step_num, total_steps, label, status, detail, duration=None):
    dur_str = f"({duration:.2f}s)" if duration is not None else ""
    status_tag = f"[{status}]"
    print(f"[{step_num:02d}/{total_steps:02d}] {label:<32} {status_tag:<10} {detail} {dur_str}")


def main():
    args = parse_args()
    print(BANNER)
    total_start_time = time.time()
    total_steps = 18

    print(f"[*] Starting Automated Evidence Collection ({total_steps} stages)...")
    print("-" * 70)

    # 1. System Info
    t0 = time.time()
    sys_info = get_system_info()
    dur = time.time() - t0
    record_collection("System Information", sys_info)
    _step_log(1, total_steps, "System Information", "OK", f"Host: {sys_info.get('Computer Name', 'Unknown')}", dur)
    if args.verbose:
        print_system_info(sys_info)

    # 2. Browser History
    t0 = time.time()
    browser_data = get_browser_history(limit_per_browser=args.browser_limit)
    dur = time.time() - t0
    total_urls = sum(len(v) for v in browser_data.values()) if isinstance(browser_data, dict) else len(browser_data)
    record_collection("Browser History", browser_data)
    _step_log(2, total_steps, "Browser History", "OK", f"{total_urls} URLs extracted across browsers", dur)
    if args.verbose:
        print_browser_history(browser_data)

    # 3. USB History
    t0 = time.time()
    usb_data = get_usb_history()
    dur = time.time() - t0
    record_collection("USB Devices", usb_data)
    _step_log(3, total_steps, "USB Device History", "OK", f"{len(usb_data)} external devices identified", dur)
    if args.verbose:
        print_usb_history(usb_data)

    # 4. Event Logs
    t0 = time.time()
    event_data = get_event_logs(evtx_path=args.evtx)
    dur = time.time() - t0
    record_collection("Windows Event Logs", event_data)
    event_status = "OK" if event_data else "NOTICE"
    event_note = f"{len(event_data)} log entries parsed" if event_data else "0 events (Admin needed for Security log)"
    _step_log(4, total_steps, "Windows Event Logs", event_status, event_note, dur)
    if args.verbose:
        print_event_logs(event_data)

    # 5. File Hash
    t0 = time.time()
    hash_target = args.hash_file or __file__
    hash_result = hash_file(hash_target)
    dur = time.time() - t0
    if hash_result:
        record_collection("File Hash", hash_result)
        _step_log(5, total_steps, "File Integrity Hash", "OK", f"SHA256: {hash_result['sha256'][:14]}...", dur)
        if args.verbose:
            print_hash(hash_result)
    else:
        _step_log(5, total_steps, "File Integrity Hash", "NOTICE", "File target could not be hashed", dur)

    # 6. Recycle Bin
    t0 = time.time()
    recycle_data = get_recycle_bin_items()
    dur = time.time() - t0
    record_collection("Recycle Bin", recycle_data)
    recoverable_count = sum(1 for item in recycle_data if item.get("is_recoverable"))
    _step_log(6, total_steps, "Recycle Bin Recovery", "OK", f"{len(recycle_data)} deleted items ({recoverable_count} recoverable payloads)", dur)
    if args.verbose:
        print_recycle_bin_items(recycle_data)

    # 7. Recently Opened Files
    t0 = time.time()
    recent_data = get_recent_files()
    dur = time.time() - t0
    record_collection("Recently Opened Files", recent_data)
    _step_log(7, total_steps, "Recently Opened Files", "OK", f"{len(recent_data)} recent file shortcuts tracked", dur)
    if args.verbose:
        print_recent_files(recent_data)

    # 8. Network Connections
    t0 = time.time()
    network_data = get_network_connections()
    dur = time.time() - t0
    record_collection("Network Connections", network_data)
    _step_log(8, total_steps, "Network Connections", "OK", f"{len(network_data)} active sockets mapped", dur)
    if args.verbose:
        print_network_connections(network_data)

    # 9. Installed Programs
    t0 = time.time()
    programs_data = get_installed_programs()
    dur = time.time() - t0
    record_collection("Installed Programs", programs_data)
    _step_log(9, total_steps, "Installed Programs", "OK", f"{len(programs_data)} registered programs listed", dur)
    if args.verbose:
        print_installed_programs(programs_data)

    # 10. Prefetch
    t0 = time.time()
    prefetch_data = get_prefetch_files()
    dur = time.time() - t0
    record_collection("Prefetch", prefetch_data)
    _step_log(10, total_steps, "Prefetch Artifacts", "OK", f"{len(prefetch_data)} execution files parsed", dur)
    if args.verbose:
        print_prefetch_files(prefetch_data)

    # 11. Scheduled Tasks
    t0 = time.time()
    tasks_data = get_scheduled_tasks()
    dur = time.time() - t0
    record_collection("Scheduled Tasks", tasks_data)
    _step_log(11, total_steps, "Scheduled Tasks", "OK", f"{len(tasks_data)} scheduled tasks checked", dur)
    if args.verbose:
        print_scheduled_tasks(tasks_data)

    # 12. DNS Cache
    t0 = time.time()
    dns_data = get_dns_cache()
    dur = time.time() - t0
    record_collection("DNS Cache", dns_data)
    _step_log(12, total_steps, "DNS Resolver Cache", "OK", f"{len(dns_data)} DNS cache records queried", dur)
    if args.verbose:
        print_dns_cache(dns_data)

    # 13. Startup / Autorun Entries
    t0 = time.time()
    autorun_data = get_autorun_entries()
    dur = time.time() - t0
    record_collection("Startup/Autorun Entries", autorun_data)
    _step_log(13, total_steps, "Startup & Autorun", "OK", f"{len(autorun_data)} persistence points discovered", dur)
    if args.verbose:
        print_autorun_entries(autorun_data)

    # 14. Running Processes
    t0 = time.time()
    process_data = get_running_processes()
    dur = time.time() - t0
    record_collection("Running Processes", process_data)
    _step_log(14, total_steps, "Running Processes", "OK", f"{len(process_data)} processes snapshotted", dur)
    if args.verbose:
        print_running_processes(process_data)

    # 15. PowerShell History
    t0 = time.time()
    ps_data = get_powershell_history()
    dur = time.time() - t0
    record_collection("PowerShell History", ps_data)
    _step_log(15, total_steps, "PowerShell History", "OK", f"{ps_data.get('total_commands', 0)} commands ({ps_data.get('suspicious_count', 0)} suspicious)", dur)
    if args.verbose:
        print_powershell_history(ps_data)

    # 16. LNK Shortcuts & JumpLists
    t0 = time.time()
    lnk_data = get_lnk_artifacts()
    dur = time.time() - t0
    record_collection("LNK Shortcuts", lnk_data)
    _step_log(16, total_steps, "Shortcut & JumpLists", "OK", f"{lnk_data.get('total_parsed', 0)} shortcut artifacts parsed", dur)
    if args.verbose:
        print_lnk_artifacts(lnk_data)

    # 17. Forensic File Carver & Recovery
    t0 = time.time()
    recovery_data = run_file_recovery()
    dur = time.time() - t0
    record_collection("File Recovery", recovery_data)
    _step_log(17, total_steps, "Data Carver & Recovery", "OK", f"{recovery_data.get('total_recovered', 0)} recoverable / carved items mapped", dur)
    if args.verbose:
        print_file_recovery(recovery_data)

    # 18. Threat Signature & YARA Scanner
    t0 = time.time()
    scan_data = scan_directory(os.path.join(tempfile.gettempdir()))
    dur = time.time() - t0
    record_collection("Threat Scanner", scan_data)
    _step_log(18, total_steps, "Threat & YARA Scanner", "OK", f"{scan_data.get('total_hits', 0)} hits across {scan_data.get('scanned_count', 0)} scanned files", dur)
    if args.verbose:
        print_scan_results(scan_data)

    print("-" * 70)
    print("[*] Running Correlation, MITRE ATT&CK & AI Summarization...")

    # Timeline & Correlation
    timeline_rows = build_timeline(
        browser_history=browser_data,
        usb_devices=usb_data,
        event_logs=event_data,
        recycle_bin_items=recycle_data,
        recent_files=recent_data,
    )
    correlation_findings = find_correlations(timeline_rows)
    suspicious_flags = flag_suspicious(event_logs=event_data, usb_devices=usb_data)
    if ps_data.get("suspicious"):
        for s in ps_data["suspicious"]:
            suspicious_flags.append(f"[HIGH] Suspicious PowerShell: {s.get('command')[:60]}")
    if scan_data.get("findings"):
        for f in scan_data["findings"]:
            suspicious_flags.append(f"[{f.get('severity', 'high').upper()}] Signature: {f.get('rule_name')}")

    cli_evidence = {
        "system-info": sys_info,
        "browser-history": browser_data,
        "usb-history": usb_data,
        "event-logs": event_data,
        "recycle-bin": recycle_data,
        "recent-files": recent_data,
        "network-connections": network_data,
        "installed-programs": programs_data,
        "prefetch": prefetch_data,
        "scheduled-tasks": tasks_data,
        "dns-cache": dns_data,
        "autoruns": autorun_data,
        "running-processes": process_data,
        "powershell-history": ps_data,
        "lnk-files": lnk_data,
        "file-carver": recovery_data,
        "threat-scanner": scan_data,
    }
    ai_summary = generate_summary(
        suspicious_flags=suspicious_flags,
        correlation_findings=correlation_findings,
        system_info=sys_info,
        evidence=cli_evidence,
        timeline_rows=timeline_rows,
    )

    # Report Generation
    print("[*] Compiling PDF Forensic Report...")
    report_path = generate_report(
        system_info=sys_info,
        browser_history=browser_data,
        usb_devices=usb_data,
        event_logs=event_data,
        hash_result=hash_result,
        investigation_summary=args.summary,
        recycle_bin_items=recycle_data,
        recent_files=recent_data,
        network_connections=network_data,
        installed_programs=programs_data,
        prefetch_files=prefetch_data,
        scheduled_tasks=tasks_data,
        dns_cache=dns_data,
        autorun_entries=autorun_data,
        running_processes=process_data,
        custody_log=load_log(),
        correlation_findings=correlation_findings,
        ai_summary=ai_summary,
        powershell_history=ps_data,
        file_recovery=recovery_data,
        lnk_artifacts=lnk_data,
        threat_scan=scan_data,
    )
    record_report_generated(report_path)

    total_duration = time.time() - total_start_time

    print("\n" + "=" * 70)
    print("                 INVESTIGATION SUMMARY SCORECARD")
    print("=" * 70)
    print(f"  Target Computer     : {sys_info.get('Computer Name', 'Unknown')}")
    print(f"  Operating System    : {sys_info.get('Windows Version', 'Unknown')}")
    print(f"  Current Operator    : {sys_info.get('Current User', 'Unknown')}")
    print(f"  Total Execution Time: {total_duration:.2f} seconds")
    print(f"  Timeline Events     : {len(timeline_rows)} chronological events aligned")
    print(f"  Correlations Found  : {len(correlation_findings)} cross-artifact patterns")
    print(f"  Suspicious Flags    : {len(suspicious_flags)} indicators")
    print(f"  Decoded Payloads    : {len(ai_summary.get('decoded_payloads', []))} obfuscated commands unpacked")
    print(f"  ML Timeline Bursts  : {len(ai_summary.get('timeline_bursts', []))} anomalous windows")
    print(f"  Overall Risk Level  : {ai_summary.get('risk_level', 'Low')} ({ai_summary.get('source', 'rule-based')})")
    print(f"  Chain of Custody    : Hash-verified log updated (chain_of_custody.json)")
    print(f"  Forensic PDF Report : {report_path}")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(1)
