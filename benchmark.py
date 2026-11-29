"""
benchmark.py
Measures how long each collection step and the report generation itself
take on the current machine, and prints a summary table.

Also prints a rough comparison against typical manual-investigation time
estimates for each artifact type. IMPORTANT: those manual-time figures are
NOT measured - they're reasonable, commonly-cited ballpark estimates for how
long a human analyst might spend manually gathering each artifact type by
hand (opening Event Viewer, checking the registry with regedit, etc). They
exist to give a sense of scale ("automated collection took 2 seconds vs.
~10 minutes doing it by hand"), not as a scientifically measured benchmark.
Edit MANUAL_ESTIMATE_MINUTES below if you have your own better numbers
(e.g. from timing yourself doing it manually once).

Usage:
    python benchmark.py                  # run all steps, print timing table
    python benchmark.py --runs 3          # average over 3 runs per step
    python benchmark.py --csv out.csv     # also export timings to CSV
"""

import argparse
import csv
import time

from system_info import get_system_info
from browser_history import get_browser_history
from usb_history import get_usb_history
from event_logs import get_event_logs
from recycle_bin import get_recycle_bin_items
from recent_files import get_recent_files
from network_connections import get_network_connections
from installed_programs import get_installed_programs
from prefetch import get_prefetch_files
from scheduled_tasks import get_scheduled_tasks
from dns_cache import get_dns_cache
from autoruns import get_autorun_entries
from process_list import get_running_processes
from hash_generator import hash_file
from analysis import build_timeline, flag_suspicious
from correlation import find_correlations
from ai_summary import generate_summary
from report_generator import generate_report

# Rough, non-measured reference points for "how long would this take a
# human analyst to do manually" - see module docstring above for caveats.
MANUAL_ESTIMATE_MINUTES = {
    "System Info": 1,
    "Browser History": 8,
    "USB History": 10,
    "Event Logs": 15,
    "Recycle Bin": 5,
    "Recent Files": 5,
    "Network Connections": 3,
    "Installed Programs": 5,
    "Prefetch": 10,
    "Scheduled Tasks": 8,
    "DNS Cache": 3,
    "Startup/Autorun": 8,
    "Running Processes": 3,
    "File Hash": 1,
    "Report Generation / write-up": 30,
}


def _time_step(label, fn, *args, **kwargs):
    start = time.perf_counter()
    result = fn(*args, **kwargs)
    elapsed = time.perf_counter() - start
    return label, elapsed, result


def run_benchmark(runs=1):
    """
    Runs each collection step `runs` times and returns a list of
    {"label": ..., "avg_seconds": ..., "min_seconds": ..., "max_seconds": ...}
    plus the collected data (from the last run) so a report can optionally
    be generated from it.
    """
    steps = [
        ("System Info", get_system_info, [], {}),
        ("Browser History", get_browser_history, [], {}),
        ("USB History", get_usb_history, [], {}),
        ("Event Logs", get_event_logs, [], {}),
        ("Recycle Bin", get_recycle_bin_items, [], {}),
        ("Recent Files", get_recent_files, [], {}),
        ("Network Connections", get_network_connections, [], {}),
        ("Installed Programs", get_installed_programs, [], {}),
        ("Prefetch", get_prefetch_files, [], {}),
        ("Scheduled Tasks", get_scheduled_tasks, [], {}),
        ("DNS Cache", get_dns_cache, [], {}),
        ("Startup/Autorun", get_autorun_entries, [], {}),
        ("Running Processes", get_running_processes, [], {}),
    ]

    timings = {}
    last_results = {}

    for label, fn, args, kwargs in steps:
        durations = []
        result = None
        for _ in range(runs):
            _, elapsed, result = _time_step(label, fn, *args, **kwargs)
            durations.append(elapsed)
        timings[label] = durations
        last_results[label] = result

    # File hash - benchmark against this script's own file as a stand-in
    hash_durations = []
    hash_result = None
    for _ in range(runs):
        start = time.perf_counter()
        hash_result = hash_file(__file__)
        hash_durations.append(time.perf_counter() - start)
    timings["File Hash"] = hash_durations
    last_results["File Hash"] = hash_result

    return timings, last_results


def benchmark_report_generation(last_results, runs=1):
    """Times full report generation using the most recently collected data."""
    sys_info = last_results.get("System Info") or {}
    browser_data = last_results.get("Browser History") or {}
    usb_data = last_results.get("USB History") or []
    event_data = last_results.get("Event Logs") or []
    recycle_data = last_results.get("Recycle Bin") or []
    recent_data = last_results.get("Recent Files") or []
    network_data = last_results.get("Network Connections") or []
    programs_data = last_results.get("Installed Programs") or []
    prefetch_data = last_results.get("Prefetch") or []
    tasks_data = last_results.get("Scheduled Tasks") or []
    dns_data = last_results.get("DNS Cache") or []
    autorun_data = last_results.get("Startup/Autorun") or []
    process_data = last_results.get("Running Processes") or []
    hash_result = last_results.get("File Hash")

    timeline_rows = build_timeline(
        browser_history=browser_data,
        usb_devices=usb_data,
        event_logs=event_data,
        recycle_bin_items=recycle_data,
        recent_files=recent_data,
    )
    suspicious_flags = flag_suspicious(event_logs=event_data, usb_devices=usb_data)
    correlation_findings = find_correlations(timeline_rows)
    ai_summary = generate_summary(suspicious_flags, correlation_findings, sys_info)

    durations = []
    for _ in range(runs):
        start = time.perf_counter()
        generate_report(
            system_info=sys_info,
            browser_history=browser_data,
            usb_devices=usb_data,
            event_logs=event_data,
            hash_result=hash_result,
            recycle_bin_items=recycle_data,
            recent_files=recent_data,
            network_connections=network_data,
            installed_programs=programs_data,
            prefetch_files=prefetch_data,
            scheduled_tasks=tasks_data,
            dns_cache=dns_data,
            autorun_entries=autorun_data,
            running_processes=process_data,
            correlation_findings=correlation_findings,
            ai_summary=ai_summary,
        )
        durations.append(time.perf_counter() - start)

    return durations


def print_report(timings, report_durations, runs):
    print("=" * 78)
    print("DIGITAL FORENSICS TOOLKIT - COLLECTION BENCHMARK")
    print(f"({runs} run(s) per step; times in seconds)")
    print("=" * 78)
    print(f"{'Step':<28} {'Avg':>8} {'Min':>8} {'Max':>8}   {'Manual est.':>12}")
    print("-" * 78)

    total_auto_seconds = 0.0
    total_manual_minutes = 0

    for label, durations in timings.items():
        avg = sum(durations) / len(durations)
        total_auto_seconds += avg
        manual_min = MANUAL_ESTIMATE_MINUTES.get(label)
        if manual_min:
            total_manual_minutes += manual_min
        manual_str = f"~{manual_min} min" if manual_min else "-"
        print(f"{label:<28} {avg:>8.3f} {min(durations):>8.3f} {max(durations):>8.3f}   {manual_str:>12}")

    if report_durations:
        avg_report = sum(report_durations) / len(report_durations)
        total_auto_seconds += avg_report
        manual_min = MANUAL_ESTIMATE_MINUTES.get("Report Generation / write-up")
        if manual_min:
            total_manual_minutes += manual_min
        manual_str = f"~{manual_min} min" if manual_min else "-"
        print(
            f"{'Report Generation':<28} {avg_report:>8.3f} {min(report_durations):>8.3f} "
            f"{max(report_durations):>8.3f}   {manual_str:>12}"
        )

    print("-" * 78)
    print(f"Total automated time: {total_auto_seconds:.2f} seconds ({total_auto_seconds/60:.2f} minutes)")
    print(f"Rough manual-investigation estimate: ~{total_manual_minutes} minutes")
    if total_auto_seconds > 0:
        speedup = (total_manual_minutes * 60) / total_auto_seconds
        print(f"Approximate speedup: ~{speedup:.0f}x")
    print()
    print(
        "Note: manual-investigation estimates above are ballpark reference figures, "
        "not empirically measured - see the module docstring for details. Edit "
        "MANUAL_ESTIMATE_MINUTES in benchmark.py if you have your own measured numbers."
    )
    print("=" * 78)


def export_csv(timings, report_durations, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["step", "avg_seconds", "min_seconds", "max_seconds", "manual_estimate_minutes"])
        for label, durations in timings.items():
            writer.writerow(
                [
                    label,
                    round(sum(durations) / len(durations), 4),
                    round(min(durations), 4),
                    round(max(durations), 4),
                    MANUAL_ESTIMATE_MINUTES.get(label, ""),
                ]
            )
        if report_durations:
            writer.writerow(
                [
                    "Report Generation",
                    round(sum(report_durations) / len(report_durations), 4),
                    round(min(report_durations), 4),
                    round(max(report_durations), 4),
                    MANUAL_ESTIMATE_MINUTES.get("Report Generation / write-up", ""),
                ]
            )
    print(f"Timings exported to {path}")


def main():
    parser = argparse.ArgumentParser(description="Benchmark the Digital Forensics Toolkit's collection steps")
    parser.add_argument("--runs", type=int, default=1, help="Number of runs to average per step (default 1)")
    parser.add_argument("--csv", default=None, help="Optional path to export timings as CSV")
    parser.add_argument(
        "--skip-report", action="store_true", help="Skip timing PDF report generation"
    )
    args = parser.parse_args()

    print(f"Running benchmark with {args.runs} run(s) per step...\n")
    timings, last_results = run_benchmark(runs=args.runs)

    report_durations = []
    if not args.skip_report:
        print("Timing report generation...")
        report_durations = benchmark_report_generation(last_results, runs=args.runs)

    print()
    print_report(timings, report_durations, args.runs)

    if args.csv:
        export_csv(timings, report_durations, args.csv)


if __name__ == "__main__":
    main()
