"""
gui.py
GUI wrapper for the Digital Forensics Toolkit using Tkinter (built into Python,
no extra install needed).

Tabs:
  1. Collection   - run each collection step, hash a file, generate the PDF
                    report. Includes a search/filter box over the output log.
  2. Timeline     - all browser visits, USB connections, and event log
                    entries merged into one chronological table. Exportable
                    to CSV.
  3. Suspicious   - simple heuristic flags (odd-hour activity, failed login
                    clusters, unrecognized USB vendors) to help you triage
                    what to look at first. Not a verdict - just a starting
                    point for your own review.

Run with:
    python gui.py
"""

import os
import sys
import threading
import queue
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

from system_info import get_system_info
from browser_history import get_browser_history
from usb_history import get_usb_history
from event_logs import get_event_logs
from hash_generator import hash_file
from report_generator import generate_report
from analysis import build_timeline, flag_suspicious, export_csv
from recycle_bin import get_recycle_bin_items
from recent_files import get_recent_files
from network_connections import get_network_connections
from installed_programs import get_installed_programs
from prefetch import get_prefetch_files
from scheduled_tasks import get_scheduled_tasks
from dns_cache import get_dns_cache
from autoruns import get_autorun_entries
from process_list import get_running_processes
from chain_of_custody import (
    load_log as load_custody_log,
    record_collection as record_custody_collection,
    record_report_generated,
    DEFAULT_LOG_PATH as DEFAULT_CUSTODY_LOG_PATH,
)
from baseline import build_snapshot, save_baseline, compare_to_baseline, format_diff_summary
from correlation import find_correlations, format_findings
from ai_summary import answer_investigation_question, build_summary_bundle, generate_summary, get_ai_status


class ForensicsGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Digital Forensics Toolkit")
        self.geometry("900x680")
        self.minsize(760, 540)

        # collected data, populated as steps run
        self.data = {
            "system_info": None,
            "browser_history": None,
            "usb_devices": None,
            "event_logs": None,
            "hash_result": None,
            "recycle_bin_items": None,
            "recent_files": None,
            "network_connections": None,
            "installed_programs": None,
            "prefetch_files": None,
            "scheduled_tasks": None,
            "dns_cache": None,
            "autorun_entries": None,
            "running_processes": None,
        }
        self._last_suspicious_flags = []
        self._last_correlation_findings = []
        self._last_ai_summary = None
        self._last_ai_bundle = None
        self.baseline_path = os.path.join(os.path.dirname(__file__), "baseline.json")
        self.timeline_rows = []  # populated by _refresh_timeline()
        self._all_log_lines = []  # full unfiltered output log, for search/filter

        self.evtx_path = tk.StringVar(value="")
        self.hash_file_path = tk.StringVar(value="")
        self.search_var = tk.StringVar(value="")
        self.known_vendors_var = tk.StringVar(value="")

        self._log_queue = queue.Queue()

        self._build_layout()
        self.after(100, self._poll_log_queue)

    # ------------------------------------------------------------------ UI

    def _build_layout(self):
        header = ttk.Frame(self, padding=10)
        header.pack(fill="x")
        ttk.Label(
            header, text="Digital Forensics Toolkit", font=("Segoe UI", 16, "bold")
        ).pack(side="left")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 5))

        self.collection_tab = ttk.Frame(self.notebook)
        self.timeline_tab = ttk.Frame(self.notebook)
        self.suspicious_tab = ttk.Frame(self.notebook)
        self.custody_tab = ttk.Frame(self.notebook)
        self.ai_summary_tab = ttk.Frame(self.notebook)

        self.notebook.add(self.collection_tab, text="Collection")
        self.notebook.add(self.timeline_tab, text="Timeline")
        self.notebook.add(self.suspicious_tab, text="Suspicious Activity")
        self.notebook.add(self.custody_tab, text="Chain of Custody")
        self.notebook.add(self.ai_summary_tab, text="AI Summary")

        self._build_collection_tab(self.collection_tab)
        self._build_timeline_tab(self.timeline_tab)
        self._build_suspicious_tab(self.suspicious_tab)
        self._build_custody_tab(self.custody_tab)
        self._build_ai_summary_tab(self.ai_summary_tab)

        # --- Status bar (shared across tabs) ---
        self.status_var = tk.StringVar(value="Ready.")
        status_bar = ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w")
        status_bar.pack(fill="x", side="bottom")

    # --- Collection tab -------------------------------------------------

    def _build_collection_tab(self, parent):
        controls = ttk.LabelFrame(parent, text="Collection Steps", padding=10)
        controls.pack(fill="x", padx=5, pady=5)

        btn_row1 = ttk.Frame(controls)
        btn_row1.pack(fill="x", pady=2)
        ttk.Button(btn_row1, text="1. System Info", command=self.run_system_info).pack(side="left", padx=3)
        ttk.Button(btn_row1, text="2. Browser History", command=self.run_browser_history).pack(side="left", padx=3)
        ttk.Button(btn_row1, text="3. USB History", command=self.run_usb_history).pack(side="left", padx=3)
        ttk.Button(btn_row1, text="4. Event Logs", command=self.run_event_logs).pack(side="left", padx=3)

        btn_row2 = ttk.Frame(controls)
        btn_row2.pack(fill="x", pady=2)
        ttk.Button(btn_row2, text="6. Recycle Bin", command=self.run_recycle_bin).pack(side="left", padx=3)
        ttk.Button(btn_row2, text="7. Recent Files", command=self.run_recent_files).pack(side="left", padx=3)
        ttk.Button(btn_row2, text="8. Network Connections", command=self.run_network_connections).pack(
            side="left", padx=3
        )
        ttk.Button(btn_row2, text="9. Installed Programs", command=self.run_installed_programs).pack(
            side="left", padx=3
        )

        btn_row3 = ttk.Frame(controls)
        btn_row3.pack(fill="x", pady=2)
        ttk.Button(btn_row3, text="10. Prefetch", command=self.run_prefetch).pack(side="left", padx=3)
        ttk.Button(btn_row3, text="11. Scheduled Tasks", command=self.run_scheduled_tasks).pack(
            side="left", padx=3
        )
        ttk.Button(btn_row3, text="12. DNS Cache", command=self.run_dns_cache).pack(side="left", padx=3)
        ttk.Button(btn_row3, text="13. Startup/Autorun", command=self.run_autoruns).pack(side="left", padx=3)
        ttk.Button(btn_row3, text="14. Running Processes", command=self.run_processes).pack(
            side="left", padx=3
        )

        evtx_row = ttk.Frame(controls)
        evtx_row.pack(fill="x", pady=4)
        ttk.Label(evtx_row, text="Optional .evtx file for offline log analysis:").pack(side="left")
        ttk.Entry(evtx_row, textvariable=self.evtx_path, width=40).pack(side="left", padx=5)
        ttk.Button(evtx_row, text="Browse...", command=self.browse_evtx).pack(side="left")

        hash_row = ttk.Frame(controls)
        hash_row.pack(fill="x", pady=4)
        ttk.Label(hash_row, text="File to hash (MD5/SHA-256):").pack(side="left")
        ttk.Entry(hash_row, textvariable=self.hash_file_path, width=40).pack(side="left", padx=5)
        ttk.Button(hash_row, text="Browse...", command=self.browse_hash_file).pack(side="left", padx=3)
        ttk.Button(hash_row, text="5. Hash File", command=self.run_hash_file).pack(side="left", padx=3)

        action_row = ttk.Frame(controls)
        action_row.pack(fill="x", pady=6)
        ttk.Button(action_row, text="Run All Steps", command=self.run_all).pack(side="left", padx=3)
        ttk.Button(action_row, text="Generate PDF Report", command=self.run_generate_report).pack(side="left", padx=3)
        ttk.Button(action_row, text="Clear Log", command=self.clear_log).pack(side="left", padx=3)
        ttk.Button(action_row, text="Launch Web Interface (Browser)", command=self.open_web_app).pack(side="right", padx=3)

        progress_frame = ttk.Frame(controls)
        progress_frame.pack(fill="x", pady=(6, 2))
        self.progress_bar = ttk.Progressbar(progress_frame, orient="horizontal", mode="determinate")
        self.progress_bar.pack(fill="x", side="top", pady=(0, 3))

        info_row = ttk.Frame(progress_frame)
        info_row.pack(fill="x")
        self.progress_label = ttk.Label(info_row, text="Status: Ready", font=("Segoe UI", 9, "bold"))
        self.progress_label.pack(side="left")
        self.progress_metrics = ttk.Label(info_row, text="Elapsed: 0.0s", foreground="#555555")
        self.progress_metrics.pack(side="right")

        summary_frame = ttk.LabelFrame(parent, text="Investigation Summary (optional)", padding=8)
        summary_frame.pack(fill="x", padx=5, pady=5)
        self.summary_text = tk.Text(summary_frame, height=3, wrap="word")
        self.summary_text.pack(fill="x")

        log_frame = ttk.LabelFrame(parent, text="Output", padding=8)
        log_frame.pack(fill="both", expand=True, padx=5, pady=5)

        search_row = ttk.Frame(log_frame)
        search_row.pack(fill="x", pady=(0, 5))
        ttk.Label(search_row, text="Filter:").pack(side="left")
        search_entry = ttk.Entry(search_row, textvariable=self.search_var, width=40)
        search_entry.pack(side="left", padx=5)
        search_entry.bind("<KeyRelease>", lambda e: self._apply_log_filter())
        ttk.Button(search_row, text="Clear Filter", command=self._clear_log_filter).pack(side="left")

        self.log_box = scrolledtext.ScrolledText(
            log_frame, wrap="word", state="disabled", font=("Consolas", 9)
        )
        self.log_box.pack(fill="both", expand=True)

    # --- Timeline tab -----------------------------------------------------

    def _build_timeline_tab(self, parent):
        top_row = ttk.Frame(parent, padding=8)
        top_row.pack(fill="x")
        ttk.Button(top_row, text="Refresh Timeline", command=self.refresh_timeline).pack(side="left", padx=3)
        ttk.Button(top_row, text="Export Timeline to CSV", command=self.export_timeline_csv).pack(
            side="left", padx=3
        )
        ttk.Label(
            top_row,
            text="(merges browser history, USB connections, and event logs by time - newest first)",
        ).pack(side="left", padx=10)

        columns = ("time", "category", "detail")
        self.timeline_tree = ttk.Treeview(parent, columns=columns, show="headings")
        self.timeline_tree.heading("time", text="Time")
        self.timeline_tree.heading("category", text="Category")
        self.timeline_tree.heading("detail", text="Detail")
        self.timeline_tree.column("time", width=150, anchor="w")
        self.timeline_tree.column("category", width=140, anchor="w")
        self.timeline_tree.column("detail", width=500, anchor="w")

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.timeline_tree.yview)
        self.timeline_tree.configure(yscrollcommand=vsb.set)

        self.timeline_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        vsb.pack(side="left", fill="y", pady=8)

    # --- Suspicious activity tab ------------------------------------------

    def _build_suspicious_tab(self, parent):
        top_row = ttk.Frame(parent, padding=8)
        top_row.pack(fill="x")
        ttk.Label(top_row, text="Known/expected USB vendors (comma-separated, optional):").pack(
            side="left"
        )
        ttk.Entry(top_row, textvariable=self.known_vendors_var, width=30).pack(side="left", padx=5)
        ttk.Button(top_row, text="Scan for Suspicious Activity", command=self.run_flag_suspicious).pack(
            side="left", padx=5
        )

        baseline_row = ttk.Frame(parent, padding=(8, 0))
        baseline_row.pack(fill="x")
        ttk.Button(baseline_row, text="Save Current State as Baseline", command=self.run_save_baseline).pack(
            side="left", padx=3
        )
        ttk.Button(
            baseline_row, text="Compare Against Baseline", command=self.run_compare_baseline
        ).pack(side="left", padx=3)
        ttk.Label(
            baseline_row,
            text="(compares installed programs, USB devices, and scheduled tasks against a saved snapshot)",
        ).pack(side="left", padx=10)

        correlation_row = ttk.Frame(parent, padding=(8, 4))
        correlation_row.pack(fill="x")
        ttk.Button(
            correlation_row, text="Find Cross-Artifact Correlations", command=self.run_find_correlations
        ).pack(side="left", padx=3)
        ttk.Label(
            correlation_row,
            text="(looks for sequences like USB activity -> browser/file activity -> deletion, or failed -> successful login, within 15 min)",
        ).pack(side="left", padx=10)

        note = ttk.Label(
            parent,
            text=(
                "Heuristic flags only - odd-hour activity (1-5am), clusters of 3+ failed logins "
                "within 10 minutes, and USB vendors outside your known list. Review each yourself; "
                "this is a starting point for triage, not a conclusion."
            ),
            wraplength=820,
            foreground="#555555",
        )
        note.pack(fill="x", padx=8, pady=(0, 6))

        self.suspicious_box = scrolledtext.ScrolledText(
            parent, wrap="word", state="disabled", font=("Consolas", 9)
        )
        self.suspicious_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # --- Chain of custody tab ---------------------------------------------

    def _build_custody_tab(self, parent):
        top_row = ttk.Frame(parent, padding=8)
        top_row.pack(fill="x")
        ttk.Button(top_row, text="Refresh Log", command=self.refresh_custody_log).pack(side="left", padx=3)
        ttk.Label(
            top_row,
            text=(
                "Every collection step below is automatically logged here with a SHA-256 hash "
                "of what was collected, so the report can be verified later. Log file: "
                f"{DEFAULT_CUSTODY_LOG_PATH}"
            ),
            wraplength=750,
            foreground="#555555",
        ).pack(side="left", padx=5)

        columns = ("timestamp", "action", "artifact", "item_count", "sha256", "operator")
        self.custody_tree = ttk.Treeview(parent, columns=columns, show="headings")
        headings = {
            "timestamp": "Timestamp",
            "action": "Action",
            "artifact": "Artifact",
            "item_count": "Items",
            "sha256": "SHA-256",
            "operator": "Operator",
        }
        widths = {
            "timestamp": 140,
            "action": 100,
            "artifact": 160,
            "item_count": 60,
            "sha256": 220,
            "operator": 100,
        }
        for col in columns:
            self.custody_tree.heading(col, text=headings[col])
            self.custody_tree.column(col, width=widths[col], anchor="w")

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.custody_tree.yview)
        self.custody_tree.configure(yscrollcommand=vsb.set)
        self.custody_tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        vsb.pack(side="left", fill="y", pady=8)

    # --- AI Summary tab -----------------------------------------------------

    def _build_ai_summary_tab(self, parent):
        top_row = ttk.Frame(parent, padding=8)
        top_row.pack(fill="x")
        ttk.Button(
            top_row, text="Generate Investigation Summary", command=self.run_generate_ai_summary
        ).pack(side="left", padx=3)
        st = get_ai_status()
        self.ai_source_var = tk.StringVar(
            value=f"AI Mode: {st['mode']} ({st['active_model']})"
        )
        ttk.Label(top_row, textvariable=self.ai_source_var, foreground="#555555").pack(
            side="left", padx=10
        )

        note = ttk.Label(
            parent,
            text=(
                "Synthesizes collected artifacts, ML behavioral outliers (IsolationForest / DGA scoring), "
                "decoded Base64 PowerShell commands, suspicious flags, and correlations into a kill-chain "
                "brief. Supports Gemini, OpenAI, Anthropic, or Ollama when configured via env vars, and "
                "runs 100% offline with built-in Forensic ML + Kill-Chain AI by default."
            ),
            wraplength=820,
            foreground="#555555",
        )
        note.pack(fill="x", padx=8, pady=(0, 6))

        self.ai_summary_box = scrolledtext.ScrolledText(
            parent, wrap="word", state="disabled", font=("Consolas", 9)
        )
        self.ai_summary_box.pack(fill="both", expand=True, padx=8, pady=(0, 6))

        ask_row = ttk.Frame(parent, padding=(8, 0, 8, 8))
        ask_row.pack(fill="x")
        ttk.Label(ask_row, text="Ask AI Copilot:").pack(side="left")
        self.ai_question_var = tk.StringVar(value="")
        ask_entry = ttk.Entry(ask_row, textvariable=self.ai_question_var)
        ask_entry.pack(side="left", fill="x", expand=True, padx=6)
        ask_entry.bind("<Return>", lambda _e: self.run_ask_ai())
        ttk.Button(ask_row, text="Ask", command=self.run_ask_ai).pack(side="left")

    # ------------------------------------------------------------- logging

    def log(self, message):
        self._log_queue.put(message)

    def _poll_log_queue(self):
        try:
            while True:
                message = self._log_queue.get_nowait()
                self._all_log_lines.append(message)
                if self._line_matches_filter(message):
                    self._append_visible_line(message)
        except queue.Empty:
            pass
        self.after(100, self._poll_log_queue)

    def _append_visible_line(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _line_matches_filter(self, line):
        term = self.search_var.get().strip().lower()
        return not term or term in line.lower()

    def _apply_log_filter(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        for line in self._all_log_lines:
            if self._line_matches_filter(line):
                self.log_box.insert("end", line + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log_filter(self):
        self.search_var.set("")
        self._apply_log_filter()

    def clear_log(self):
        self._all_log_lines = []
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def set_status(self, text):
        self.status_var.set(text)

    def _log_custody(self, label, data):
        try:
            record_custody_collection(label, data)
            self.after(0, self.refresh_custody_log)
        except Exception as e:
            self.log(f"  [!] Chain-of-custody logging failed for {label}: {e}")

    def refresh_custody_log(self):
        for row in self.custody_tree.get_children():
            self.custody_tree.delete(row)
        log = load_custody_log()
        for entry in log:
            count = entry.get("item_count")
            self.custody_tree.insert(
                "",
                "end",
                values=(
                    entry.get("timestamp", ""),
                    entry.get("action", ""),
                    entry.get("artifact", ""),
                    count if count is not None else "",
                    entry.get("sha256", ""),
                    entry.get("operator", ""),
                ),
            )

    # ------------------------------------------------------------ browsing

    def browse_evtx(self):
        path = filedialog.askopenfilename(
            title="Select .evtx file", filetypes=[("Windows Event Log", "*.evtx"), ("All files", "*.*")]
        )
        if path:
            self.evtx_path.set(path)

    def browse_hash_file(self):
        path = filedialog.askopenfilename(title="Select file to hash")
        if path:
            self.hash_file_path.set(path)

    # --------------------------------------------------------- run threads

    def _run_in_thread(self, target):
        thread = threading.Thread(target=target, daemon=True)
        thread.start()

    def run_system_info(self):
        self._run_in_thread(self._do_system_info)

    def _do_system_info(self):
        self.set_status("Collecting system information...")
        self.log("=== System Information ===")
        try:
            info = get_system_info()
            self.data["system_info"] = info
            self._log_custody("System Information", info)
            for k, v in info.items():
                self.log(f"  {k}: {v}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_browser_history(self):
        self._run_in_thread(self._do_browser_history)

    def _do_browser_history(self):
        self.set_status("Collecting browser history...")
        self.log("=== Browser History ===")
        try:
            history = get_browser_history()
            self.data["browser_history"] = history
            self._log_custody("Browser History", history)
            for browser, entries in history.items():
                self.log(f"  [{browser}] {len(entries)} entries")
                for entry in entries[:10]:
                    self.log(f"    {entry['visit_time']}  {entry['url']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_usb_history(self):
        self._run_in_thread(self._do_usb_history)

    def _do_usb_history(self):
        self.set_status("Collecting USB history...")
        self.log("=== USB Devices ===")
        try:
            devices = get_usb_history()
            self.data["usb_devices"] = devices
            self._log_custody("USB Devices", devices)
            if not devices:
                self.log("  (no data found - not Windows, or no USB history)")
            for d in devices:
                self.log(
                    f"  {d['device_name']}  |  Vendor: {d['vendor']}  |  Last Connected: {d['last_connected']}"
                )
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_event_logs(self):
        self._run_in_thread(self._do_event_logs)

    def _do_event_logs(self):
        self.set_status("Collecting event logs...")
        self.log("=== Windows Event Logs ===")
        evtx = self.evtx_path.get().strip() or None
        try:
            events = get_event_logs(evtx_path=evtx)
            self.data["event_logs"] = events
            self._log_custody("Windows Event Logs", events)
            if not events:
                self.log("  (no data found)")
            for e in events:
                self.log(f"  {e['event_id']} - {e['description']}  |  {e['time_generated']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_recycle_bin(self):
        self._run_in_thread(self._do_recycle_bin)

    def _do_recycle_bin(self):
        self.set_status("Scanning Recycle Bin...")
        self.log("=== Recycle Bin ===")
        try:
            items = get_recycle_bin_items()
            self.data["recycle_bin_items"] = items
            self._log_custody("Recycle Bin", items)
            if not items:
                self.log("  (no data found - not Windows, empty, or permission denied)")
            for item in items[:20]:
                self.log(
                    f"  {item['deleted_time']}  |  {item['original_path']}  |  {item['file_size']} bytes"
                )
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_recent_files(self):
        self._run_in_thread(self._do_recent_files)

    def _do_recent_files(self):
        self.set_status("Collecting recently opened files...")
        self.log("=== Recently Opened Files ===")
        try:
            files = get_recent_files()
            self.data["recent_files"] = files
            self._log_custody("Recently Opened Files", files)
            if not files:
                self.log("  (no data found - not Windows, or Recent folder empty)")
            for f in files[:20]:
                self.log(f"  {f['accessed_time']}  |  {f['shortcut_name']}  ->  {f['target_path']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_network_connections(self):
        self._run_in_thread(self._do_network_connections)

    def _do_network_connections(self):
        self.set_status("Snapshotting network connections...")
        self.log("=== Network Connections ===")
        try:
            conns = get_network_connections()
            self.data["network_connections"] = conns
            self._log_custody("Network Connections", conns)
            if not conns:
                self.log("  (no data found - permission denied, or no active connections)")
            for c in conns[:30]:
                remote = c["remote_addr"] or "-"
                self.log(
                    f"  {c['proto']} {c['local_addr']} -> {remote} [{c['status']}] "
                    f"PID {c['pid']} ({c['process_name']})"
                )
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_installed_programs(self):
        self._run_in_thread(self._do_installed_programs)

    def _do_installed_programs(self):
        self.set_status("Collecting installed programs...")
        self.log("=== Installed Programs ===")
        try:
            programs = get_installed_programs()
            self.data["installed_programs"] = programs
            self._log_custody("Installed Programs", programs)
            if not programs:
                self.log("  (no data found - not Windows)")
            for p in programs[:30]:
                self.log(f"  {p['name']}  |  v{p['version']}  |  {p['publisher']}  |  Installed: {p['install_date']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_prefetch(self):
        self._run_in_thread(self._do_prefetch)

    def _do_prefetch(self):
        self.set_status("Reading Prefetch files...")
        self.log("=== Prefetch (Program Execution History) ===")
        try:
            data = get_prefetch_files()
            self.data["prefetch_files"] = data
            self._log_custody("Prefetch", data)
            if not data:
                self.log("  (no data found - not Windows, or permission denied)")
            for r in data[:30]:
                self.log(f"  {r['program']}  last run: {r['last_run']}  |  first seen: {r['first_run']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_scheduled_tasks(self):
        self._run_in_thread(self._do_scheduled_tasks)

    def _do_scheduled_tasks(self):
        self.set_status("Reading scheduled tasks...")
        self.log("=== Scheduled Tasks ===")
        try:
            data = get_scheduled_tasks()
            self.data["scheduled_tasks"] = data
            self._log_custody("Scheduled Tasks", data)
            if not data:
                self.log("  (no data found - not Windows, or schtasks unavailable)")
            for t in data[:30]:
                self.log(f"  {t['task_name']}  status: {t['status']}  next: {t['next_run_time']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_dns_cache(self):
        self._run_in_thread(self._do_dns_cache)

    def _do_dns_cache(self):
        self.set_status("Reading DNS cache...")
        self.log("=== DNS Cache ===")
        try:
            data = get_dns_cache()
            self.data["dns_cache"] = data
            self._log_custody("DNS Cache", data)
            if not data:
                self.log("  (no data found - not Windows, or cache empty)")
            for e in data[:30]:
                self.log(f"  {e['hostname']}  type: {e['record_type']}  ttl: {e['ttl']}  -> {e['data']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_autoruns(self):
        self._run_in_thread(self._do_autoruns)

    def _do_autoruns(self):
        self.set_status("Reading startup/autorun entries...")
        self.log("=== Startup / Autorun Entries ===")
        try:
            data = get_autorun_entries()
            self.data["autorun_entries"] = data
            self._log_custody("Startup/Autorun Entries", data)
            if not data:
                self.log("  (no data found - not Windows, or nothing configured)")
            for e in data[:30]:
                self.log(f"  [{e['source']}]  {e['name']}  ->  {e['command']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_processes(self):
        self._run_in_thread(self._do_processes)

    def _do_processes(self):
        self.set_status("Listing running processes...")
        self.log("=== Running Processes ===")
        try:
            data = get_running_processes()
            self.data["running_processes"] = data
            self._log_custody("Running Processes", data)
            if not data:
                self.log("  (no data found)")
            for p in data[:30]:
                self.log(f"  PID {p['pid']}  {p['name']}  user: {p['username']}  started: {p['started']}")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def run_hash_file(self):
        target = self.hash_file_path.get().strip()
        if not target:
            messagebox.showwarning("No file selected", "Choose a file to hash first.")
            return
        self._run_in_thread(lambda: self._do_hash_file(target))

    def _do_hash_file(self, target):
        self.set_status("Hashing file...")
        self.log("=== File Hash ===")
        try:
            result = hash_file(target)
            self.data["hash_result"] = result
            if result:
                self._log_custody("File Hash", result)
                self.log(f"  File   : {result['file']}")
                self.log(f"  Size   : {result['size_bytes']} bytes")
                self.log(f"  MD5    : {result['md5']}")
                self.log(f"  SHA256 : {result['sha256']}")
            else:
                self.log("  [!] File not found.")
        except Exception as e:
            self.log(f"  [!] Error: {e}")
        self.set_status("Ready.")

    def open_web_app(self):
        import webbrowser
        webbrowser.open("http://localhost:8000")

    def _update_progress(self, current_step, total_steps, title, detail=""):
        pct = int((current_step / total_steps) * 100) if total_steps else 0
        self.progress_bar["value"] = pct
        self.progress_label.config(text=f"[{current_step}/{total_steps}] {title}")
        self.set_status(f"[{pct}%] {title} {detail}")

    def run_all(self):
        self._run_in_thread(self._do_run_all)

    def _do_run_all(self):
        import time
        t0 = time.time()
        steps = [
            ("System Info", self._do_system_info),
            ("Browser History", self._do_browser_history),
            ("USB History", self._do_usb_history),
            ("Event Logs", self._do_event_logs),
            ("Recycle Bin", self._do_recycle_bin),
            ("Recent Files", self._do_recent_files),
            ("Network Connections", self._do_network_connections),
            ("Installed Programs", self._do_installed_programs),
            ("Prefetch", self._do_prefetch),
            ("Scheduled Tasks", self._do_scheduled_tasks),
            ("DNS Cache", self._do_dns_cache),
            ("Startup/Autoruns", self._do_autoruns),
            ("Running Processes", self._do_processes),
        ]
        total = len(steps) + 1  # +1 for hash file
        self.log("=" * 60)
        self.log(f"[*] Starting Full Forensics Collection Pipeline ({total} steps)...")
        self.log("=" * 60)

        for i, (name, fn) in enumerate(steps, 1):
            elapsed = round(time.time() - t0, 1)
            self._update_progress(i, total, name, f"(Elapsed: {elapsed}s)")
            self.progress_metrics.config(text=f"Elapsed: {elapsed}s")
            fn()

        target = self.hash_file_path.get().strip() or os.path.abspath(__file__)
        self._update_progress(total, total, "File Hash", "")
        self._do_hash_file(target)

        dur = round(time.time() - t0, 2)
        self.progress_bar["value"] = 100
        self.progress_label.config(text=f"✓ All {total} steps completed ({dur}s)")
        self.progress_metrics.config(text=f"Finished in {dur}s")
        self.set_status(f"Collection complete: {total} steps finished in {dur}s.")
        self.log("=" * 60)
        self.log(f"[✓] Complete: All {total} forensic collections finished in {dur}s!")
        self.log("=" * 60)
        self.after(200, self.refresh_timeline)
        self.after(400, self.refresh_custody_log)

    def run_generate_report(self):
        self._run_in_thread(self._do_generate_report)

    def _do_generate_report(self):
        self.set_status("Generating PDF report...")
        self.log("=== Generating Report ===")

        if self.data["system_info"] is None:
            self._do_system_info()
        if self.data["browser_history"] is None:
            self.data["browser_history"] = {}
        if self.data["usb_devices"] is None:
            self.data["usb_devices"] = []
        if self.data["event_logs"] is None:
            self.data["event_logs"] = []

        summary = self.summary_text.get("1.0", "end").strip()

        try:
            path = generate_report(
                system_info=self.data["system_info"],
                browser_history=self.data["browser_history"],
                usb_devices=self.data["usb_devices"],
                event_logs=self.data["event_logs"],
                hash_result=self.data["hash_result"],
                investigation_summary=summary,
                recycle_bin_items=self.data.get("recycle_bin_items"),
                recent_files=self.data.get("recent_files"),
                network_connections=self.data.get("network_connections"),
                installed_programs=self.data.get("installed_programs"),
                prefetch_files=self.data.get("prefetch_files"),
                scheduled_tasks=self.data.get("scheduled_tasks"),
                dns_cache=self.data.get("dns_cache"),
                autorun_entries=self.data.get("autorun_entries"),
                running_processes=self.data.get("running_processes"),
                custody_log=load_custody_log(),
                correlation_findings=find_correlations(self.timeline_rows or build_timeline(
                    browser_history=self.data.get("browser_history"),
                    usb_devices=self.data.get("usb_devices"),
                    event_logs=self.data.get("event_logs"),
                    recycle_bin_items=self.data.get("recycle_bin_items"),
                    recent_files=self.data.get("recent_files"),
                )),
                ai_summary=self._last_ai_summary or generate_summary(
                    suspicious_flags=self._last_suspicious_flags,
                    correlation_findings=self._last_correlation_findings,
                    system_info=self.data.get("system_info"),
                ),
            )
            self.log(f"  Report written to: {path}")
            try:
                record_report_generated(path)
                self.after(0, self.refresh_custody_log)
            except Exception as e:
                self.log(f"  [!] Chain-of-custody logging failed for report: {e}")
            self.set_status(f"Report generated: {path}")
            self._offer_to_open(path)
        except Exception as e:
            self.log(f"  [!] Error generating report: {e}")
            self.set_status("Error generating report.")

    def _offer_to_open(self, path):
        def ask():
            if messagebox.askyesno("Report Generated", f"Report saved to:\n{path}\n\nOpen it now?"):
                self._open_file(path)

        self.after(0, ask)

    def _open_file(self, path):
        try:
            if sys.platform == "win32":
                os.startfile(path)  # noqa: Windows-only
            elif sys.platform == "darwin":
                os.system(f'open "{path}"')
            else:
                os.system(f'xdg-open "{path}"')
        except Exception as e:
            messagebox.showerror("Could not open file", str(e))

    # --------------------------------------------------------------- timeline

    def refresh_timeline(self):
        self.timeline_rows = build_timeline(
            browser_history=self.data.get("browser_history"),
            usb_devices=self.data.get("usb_devices"),
            event_logs=self.data.get("event_logs"),
            recycle_bin_items=self.data.get("recycle_bin_items"),
            recent_files=self.data.get("recent_files"),
        )
        for row in self.timeline_tree.get_children():
            self.timeline_tree.delete(row)
        for row in self.timeline_rows:
            self.timeline_tree.insert(
                "", "end", values=(row["time_str"], row["category"], row["detail"])
            )
        self.set_status(f"Timeline refreshed: {len(self.timeline_rows)} entries.")

    def export_timeline_csv(self):
        if not self.timeline_rows:
            self.refresh_timeline()
        if not self.timeline_rows:
            messagebox.showinfo("Nothing to export", "Run some collection steps first.")
            return

        path = filedialog.asksaveasfilename(
            title="Save Timeline CSV",
            defaultextension=".csv",
            filetypes=[("CSV file", "*.csv")],
            initialfile="forensics_timeline.csv",
        )
        if not path:
            return
        try:
            export_csv(
                self.timeline_rows,
                fieldnames=["time_str", "category", "detail"],
                output_path=path,
            )
            messagebox.showinfo("Exported", f"Timeline exported to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export failed", str(e))

    # --------------------------------------------------------- suspicious

    def run_flag_suspicious(self):
        self._run_in_thread(self._do_flag_suspicious)

    def _do_flag_suspicious(self):
        self.set_status("Scanning for suspicious activity...")
        vendors_raw = self.known_vendors_var.get().strip()
        known_vendors = [v.strip() for v in vendors_raw.split(",")] if vendors_raw else None

        flags = flag_suspicious(
            event_logs=self.data.get("event_logs"),
            usb_devices=self.data.get("usb_devices"),
            known_usb_vendors=known_vendors,
        )
        self._last_suspicious_flags = flags

        self.suspicious_box.configure(state="normal")
        self.suspicious_box.delete("1.0", "end")
        if not flags:
            self.suspicious_box.insert(
                "end", "No flags raised based on current heuristics and collected data.\n"
            )
        else:
            self.suspicious_box.insert("end", f"{len(flags)} item(s) flagged for review:\n\n")
            for f in flags:
                self.suspicious_box.insert("end", f"  - {f}\n")
        self.suspicious_box.configure(state="disabled")
        self.set_status("Ready.")

    # ---------------------------------------------------------- correlation

    def run_find_correlations(self):
        self._run_in_thread(self._do_find_correlations)

    def _do_find_correlations(self):
        self.set_status("Scanning for cross-artifact correlations...")
        if not self.timeline_rows:
            self.refresh_timeline()

        try:
            findings = find_correlations(self.timeline_rows)
            self._last_correlation_findings = findings
            summary = format_findings(findings)
        except Exception as e:
            summary = f"[!] Error finding correlations: {e}"

        self.suspicious_box.configure(state="normal")
        self.suspicious_box.delete("1.0", "end")
        self.suspicious_box.insert("end", "=== Cross-Artifact Correlations ===\n\n")
        self.suspicious_box.insert("end", summary + "\n")
        self.suspicious_box.configure(state="disabled")
        self.set_status("Ready.")

    # ---------------------------------------------------------- ai summary

    def _gui_evidence_dict(self):
        return {
            "system-info": self.data.get("system_info") or {},
            "browser-history": self.data.get("browser_history") or {},
            "usb-history": self.data.get("usb_devices") or [],
            "event-logs": self.data.get("event_logs") or [],
            "recycle-bin": self.data.get("recycle_bin_items") or [],
            "recent-files": self.data.get("recent_files") or [],
            "network-connections": self.data.get("network_connections") or [],
            "installed-programs": self.data.get("installed_programs") or [],
            "prefetch": self.data.get("prefetch_files") or [],
            "scheduled-tasks": self.data.get("scheduled_tasks") or [],
            "dns-cache": self.data.get("dns_cache") or [],
            "autoruns": self.data.get("autorun_entries") or [],
            "running-processes": self.data.get("running_processes") or [],
        }

    def run_generate_ai_summary(self):
        self._run_in_thread(self._do_generate_ai_summary)

    def _do_generate_ai_summary(self):
        self.set_status("Generating AI investigation summary...")

        if not self._last_suspicious_flags:
            self._do_flag_suspicious()
        if not self._last_correlation_findings:
            self._do_find_correlations()

        ev = self._gui_evidence_dict()
        try:
            self._last_ai_bundle = build_summary_bundle(
                suspicious_flags=self._last_suspicious_flags,
                correlation_findings=self._last_correlation_findings,
                system_info=self.data.get("system_info"),
                evidence=ev,
                timeline_rows=self.timeline_rows,
            )
            summary = generate_summary(
                suspicious_flags=self._last_suspicious_flags,
                correlation_findings=self._last_correlation_findings,
                system_info=self.data.get("system_info"),
                evidence=ev,
                timeline_rows=self.timeline_rows,
            )
            self._last_ai_summary = summary
        except Exception as e:
            self.ai_summary_box.configure(state="normal")
            self.ai_summary_box.delete("1.0", "end")
            self.ai_summary_box.insert("end", f"[!] Error generating summary: {e}\n")
            self.ai_summary_box.configure(state="disabled")
            self.set_status("Ready.")
            return

        self.ai_source_var.set(f"Source: {summary['source']}  |  Risk level: {summary['risk_level']}")
        self.ai_summary_box.configure(state="normal")
        self.ai_summary_box.delete("1.0", "end")
        self.ai_summary_box.insert("end", summary["narrative"] + "\n")
        self.ai_summary_box.configure(state="disabled")
        self.set_status("Ready.")

    def run_ask_ai(self):
        q = self.ai_question_var.get().strip()
        if not q:
            return
        self.ai_question_var.set("")
        self._run_in_thread(lambda: self._do_ask_ai(q))

    def _do_ask_ai(self, question):
        self.set_status("AI Copilot analyzing evidence...")
        ev = self._gui_evidence_dict()
        if self._last_ai_bundle is None:
            self._last_ai_bundle = build_summary_bundle(
                suspicious_flags=self._last_suspicious_flags,
                correlation_findings=self._last_correlation_findings,
                system_info=self.data.get("system_info"),
                evidence=ev,
                timeline_rows=self.timeline_rows,
            )
        try:
            resp = answer_investigation_question(
                question,
                self._last_ai_bundle,
                evidence=ev,
                timeline_rows=self.timeline_rows,
            )
            block = f"\n\n--- Copilot Q&A ({resp['source']}) ---\nQ: {question}\n{resp['answer']}\n"
        except Exception as e:
            block = f"\n\n[!] Copilot error: {e}\n"
        self.ai_summary_box.configure(state="normal")
        self.ai_summary_box.insert("end", block)
        self.ai_summary_box.see("end")
        self.ai_summary_box.configure(state="disabled")
        self.set_status("Ready.")

    def run_save_baseline(self):
        self._run_in_thread(self._do_save_baseline)

    def _do_save_baseline(self):
        snapshot = build_snapshot(
            installed_programs=self.data.get("installed_programs"),
            usb_devices=self.data.get("usb_devices"),
            scheduled_tasks=self.data.get("scheduled_tasks"),
            autorun_entries=self.data.get("autorun_entries"),
        )
        try:
            save_baseline(snapshot, self.baseline_path)
            self.log(f"=== Baseline saved to {self.baseline_path} ===")
            self.set_status("Baseline saved.")
        except Exception as e:
            self.log(f"  [!] Error saving baseline: {e}")
            self.set_status("Error saving baseline.")

    def run_compare_baseline(self):
        self._run_in_thread(self._do_compare_baseline)

    def _do_compare_baseline(self):
        self.set_status("Comparing against baseline...")
        snapshot = build_snapshot(
            installed_programs=self.data.get("installed_programs"),
            usb_devices=self.data.get("usb_devices"),
            scheduled_tasks=self.data.get("scheduled_tasks"),
            autorun_entries=self.data.get("autorun_entries"),
        )
        try:
            diff = compare_to_baseline(snapshot, self.baseline_path)
            summary = format_diff_summary(diff)
        except Exception as e:
            summary = f"[!] Error comparing baseline: {e}"

        self.suspicious_box.configure(state="normal")
        self.suspicious_box.delete("1.0", "end")
        self.suspicious_box.insert("end", "=== Baseline Comparison ===\n\n")
        self.suspicious_box.insert("end", summary + "\n")
        self.suspicious_box.configure(state="disabled")
        self.set_status("Ready.")


if __name__ == "__main__":
    app = ForensicsGUI()
    app.mainloop()
