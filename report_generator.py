"""
report_generator.py
Builds the final forensic_report.pdf from all collected artifact data.
"""

import os
from datetime import datetime
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)

REPORT_DIR = os.path.join(os.path.dirname(__file__), "reports")
REPORT_PATH = os.path.join(REPORT_DIR, "forensic_report.pdf")


def _styles():
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            spaceBefore=16,
            spaceAfter=8,
            textColor=colors.HexColor("#1a1a2e"),
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=22,
            spaceAfter=6,
        )
    )
    return styles


def _table_from_dicts(rows, headers, col_widths=None):
    """Builds a styled reportlab Table from a list of dicts."""
    data = [headers]
    for row in rows:
        data.append([str(row.get(h, "")) for h in headers])

    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2b2d42")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def generate_report(
    system_info,
    browser_history,
    usb_devices,
    event_logs,
    hash_result,
    investigation_summary="",
    output_path=None,
    recycle_bin_items=None,
    recent_files=None,
    network_connections=None,
    installed_programs=None,
    prefetch_files=None,
    scheduled_tasks=None,
    dns_cache=None,
    autorun_entries=None,
    running_processes=None,
    custody_log=None,
    correlation_findings=None,
    ai_summary=None,
    powershell_history=None,
    file_recovery=None,
    lnk_artifacts=None,
    threat_scan=None,
    **kwargs,
):
    """
    Assembles all sections into a single PDF report.
    """
    os.makedirs(REPORT_DIR, exist_ok=True)
    output_path = output_path or REPORT_PATH

    styles = _styles()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
    )
    story = []

    # --- Title ---
    story.append(Paragraph("Digital Forensics Toolkit", styles["ReportTitle"]))
    story.append(
        Paragraph(
            f"Forensic Report generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    # --- AI-Assisted Investigation Summary ---
    if ai_summary:
        story.append(Paragraph("Investigation Summary & Risk Assessment", styles["SectionHeading"]))
        story.append(
            Paragraph(
                f"<b>Risk Level: {_xml_escape(str(ai_summary.get('risk_level', 'Unknown')))}</b> "
                f"(source: {_xml_escape(str(ai_summary.get('source', 'unknown')))})",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 4))
        for para in ai_summary.get("narrative", "").split("\n"):
            if para.strip():
                story.append(Paragraph(_xml_escape(para), styles["Normal"]))
        decoded = ai_summary.get("decoded_payloads") or []
        if decoded:
            story.append(Spacer(1, 6))
            story.append(Paragraph("<b>Deobfuscated Commands &amp; Payloads</b>", styles["Normal"]))
            dec_rows = [
                {
                    "Context": str(d.get("context", ""))[:35],
                    "Severity": str(d.get("risk_severity", "")).upper(),
                    "Decoded": str(d.get("decoded_text", ""))[:90],
                }
                for d in decoded[:10]
            ]
            story.append(_table_from_dicts(dec_rows, ["Context", "Severity", "Decoded"], col_widths=[140, 60, 270]))
        story.append(Spacer(1, 12))

    # --- System Information ---
    story.append(Paragraph("System Information", styles["SectionHeading"]))
    sys_rows = [{"Field": k, "Value": v} for k, v in system_info.items()]
    story.append(_table_from_dicts(sys_rows, ["Field", "Value"], col_widths=[150, 320]))

    # --- Browser History ---
    story.append(Paragraph("Browser History", styles["SectionHeading"]))
    for browser, entries in browser_history.items():
        story.append(Paragraph(f"<b>{browser}</b> ({len(entries)} entries)", styles["Normal"]))
        if entries:
            preview = entries[:25]  # cap per browser to keep report readable
            story.append(
                _table_from_dicts(
                    preview,
                    ["visit_time", "title", "url"],
                    col_widths=[100, 150, 220],
                )
            )
        else:
            story.append(Paragraph("No history found.", styles["Normal"]))
        story.append(Spacer(1, 8))

    # --- USB History ---
    story.append(Paragraph("USB Devices", styles["SectionHeading"]))
    if usb_devices:
        story.append(
            _table_from_dicts(
                usb_devices,
                ["device_name", "vendor", "last_connected"],
                col_widths=[180, 140, 150],
            )
        )
    else:
        story.append(Paragraph("No USB history found.", styles["Normal"]))

    # --- Event Logs ---
    story.append(Paragraph("Windows Event Logs", styles["SectionHeading"]))
    if event_logs:
        story.append(
            _table_from_dicts(
                event_logs,
                ["event_id", "description", "time_generated"],
                col_widths=[70, 180, 220],
            )
        )
    else:
        story.append(Paragraph("No matching event log entries found.", styles["Normal"]))

    # --- Recycle Bin ---
    story.append(Paragraph("Recycle Bin", styles["SectionHeading"]))
    if recycle_bin_items:
        story.append(
            _table_from_dicts(
                recycle_bin_items[:50],
                ["deleted_time", "original_path", "file_size"],
                col_widths=[110, 300, 80],
            )
        )
    else:
        story.append(Paragraph("No deleted files found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Recently Opened Files ---
    story.append(Paragraph("Recently Opened Files", styles["SectionHeading"]))
    if recent_files:
        story.append(
            _table_from_dicts(
                recent_files[:50],
                ["accessed_time", "shortcut_name", "target_path"],
                col_widths=[100, 150, 240],
            )
        )
    else:
        story.append(Paragraph("No recent files found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Network Connections ---
    story.append(Paragraph("Network Connections (snapshot)", styles["SectionHeading"]))
    if network_connections:
        story.append(
            _table_from_dicts(
                network_connections[:50],
                ["proto", "local_addr", "remote_addr", "status", "process_name"],
                col_widths=[35, 105, 105, 75, 170],
            )
        )
    else:
        story.append(Paragraph("No connection data captured.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Installed Programs ---
    story.append(Paragraph("Installed Programs", styles["SectionHeading"]))
    if installed_programs:
        story.append(
            _table_from_dicts(
                installed_programs[:100],
                ["name", "version", "publisher", "install_date"],
                col_widths=[190, 60, 130, 90],
            )
        )
    else:
        story.append(Paragraph("No installed program data found.", styles["Normal"]))

    # --- Prefetch ---
    story.append(Paragraph("Prefetch (Program Execution History)", styles["SectionHeading"]))
    if prefetch_files:
        story.append(
            _table_from_dicts(
                prefetch_files[:50],
                ["program", "last_run", "first_run"],
                col_widths=[220, 140, 140],
            )
        )
    else:
        story.append(Paragraph("No prefetch data found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Scheduled Tasks ---
    story.append(Paragraph("Scheduled Tasks", styles["SectionHeading"]))
    if scheduled_tasks:
        story.append(
            _table_from_dicts(
                scheduled_tasks[:50],
                ["task_name", "status", "next_run_time", "last_run_time"],
                col_widths=[220, 60, 100, 120],
            )
        )
    else:
        story.append(Paragraph("No scheduled task data found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- DNS Cache ---
    story.append(Paragraph("DNS Cache", styles["SectionHeading"]))
    if dns_cache:
        story.append(
            _table_from_dicts(
                dns_cache[:50],
                ["hostname", "record_type", "ttl", "data"],
                col_widths=[220, 60, 60, 160],
            )
        )
    else:
        story.append(Paragraph("No DNS cache data found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Startup / Autorun Entries ---
    story.append(Paragraph("Startup / Autorun Entries", styles["SectionHeading"]))
    if autorun_entries:
        story.append(
            _table_from_dicts(
                autorun_entries[:50],
                ["source", "name", "command"],
                col_widths=[140, 120, 210],
            )
        )
    else:
        story.append(Paragraph("No autorun entries found.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Running Processes ---
    story.append(Paragraph("Running Processes", styles["SectionHeading"]))
    if running_processes:
        story.append(
            _table_from_dicts(
                running_processes[:100],
                ["pid", "name", "username", "started"],
                col_widths=[45, 170, 120, 135],
            )
        )
    else:
        story.append(Paragraph("No running process data captured.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- File Hash ---
    story.append(Paragraph("File Hash", styles["SectionHeading"]))
    if hash_result:
        hash_rows = [
            {"Field": "File", "Value": hash_result["file"]},
            {"Field": "Size (bytes)", "Value": hash_result["size_bytes"]},
            {"Field": "MD5", "Value": hash_result["md5"]},
            {"Field": "SHA256", "Value": hash_result["sha256"]},
        ]
        story.append(_table_from_dicts(hash_rows, ["Field", "Value"], col_widths=[100, 370]))
    else:
        story.append(Paragraph("No file hashed.", styles["Normal"]))

    # --- Chain of Custody ---
    story.append(Paragraph("Chain of Custody", styles["SectionHeading"]))
    if custody_log:
        custody_rows = [
            {
                "timestamp": e.get("timestamp", ""),
                "action": e.get("action", ""),
                "artifact": e.get("artifact", ""),
                "sha256": (e.get("sha256") or "")[:24] + "...",
            }
            for e in custody_log
        ]
        story.append(
            _table_from_dicts(
                custody_rows,
                ["timestamp", "action", "artifact", "sha256"],
                col_widths=[100, 80, 130, 160],
            )
        )
    else:
        story.append(Paragraph("No chain-of-custody entries recorded.", styles["Normal"]))
    story.append(Spacer(1, 8))

    # --- Cross-Artifact Correlations ---
    story.append(Paragraph("Cross-Artifact Correlations", styles["SectionHeading"]))
    if correlation_findings:
        for i, finding in enumerate(correlation_findings, 1):
            story.append(
                Paragraph(f"<b>{i}. {finding['pattern']}</b>", styles["Normal"])
            )
            story.append(Paragraph(finding["description"], styles["Normal"]))
            event_rows = [
                {"time": e["time_str"], "category": e["category"], "detail": e["detail"]}
                for e in finding["events"]
            ]
            story.append(
                _table_from_dicts(
                    event_rows, ["time", "category", "detail"], col_widths=[100, 100, 320]
                )
            )
            story.append(Spacer(1, 6))
    else:
        story.append(
            Paragraph(
                "No cross-artifact correlations found with the current data and time window.",
                styles["Normal"],
            )
        )
    story.append(Spacer(1, 8))

    # --- PowerShell Command History ---
    if powershell_history and powershell_history.get("entries"):
        story.append(Paragraph("PowerShell Console History", styles["SectionHeading"]))
        ps_rows = [
            {"User": e.get("user", ""), "Line": e.get("line_number", ""), "Command": e.get("command", "")[:70], "Suspicious": "YES" if e.get("is_suspicious") else "No"}
            for e in powershell_history.get("entries", [])[-25:]
        ]
        story.append(_table_from_dicts(ps_rows, ["User", "Line", "Command", "Suspicious"], col_widths=[70, 40, 310, 50]))
        story.append(Spacer(1, 8))

    # --- File Recovery & Carving ---
    if file_recovery and (file_recovery.get("carved_files") or file_recovery.get("recycle_bin_recovered")):
        story.append(Paragraph("Forensic File Recovery & Data Carver", styles["SectionHeading"]))
        carved_rows = [
            {"Name": c.get("name", "")[:28], "Type": c.get("type", ""), "Offset": f"0x{c.get('offset', 0):08X}", "Size (bytes)": c.get("size_bytes", "")}
            for c in file_recovery.get("carved_files", [])[:15]
        ]
        if carved_rows:
            story.append(_table_from_dicts(carved_rows, ["Name", "Type", "Offset", "Size (bytes)"], col_widths=[160, 90, 90, 130]))
            story.append(Spacer(1, 6))

    # --- Shortcut (LNK) Forensics ---
    if lnk_artifacts and lnk_artifacts.get("items"):
        story.append(Paragraph("Windows Shortcut (.LNK) & JumpLists", styles["SectionHeading"]))
        lnk_rows = [
            {"Shortcut": item.get("lnk_filename", "")[:25], "Target Path": item.get("target_path", "")[:45], "Drive Type": item.get("drive_type", "")[:18], "Modified": item.get("target_modified", "")}
            for item in lnk_artifacts.get("items", [])[:20]
        ]
        story.append(_table_from_dicts(lnk_rows, ["Shortcut", "Target Path", "Drive Type", "Modified"], col_widths=[110, 190, 90, 80]))
        story.append(Spacer(1, 8))

    # --- Threat Signature & YARA Detections ---
    if threat_scan and threat_scan.get("findings"):
        story.append(Paragraph("Threat Signatures & YARA Detections", styles["SectionHeading"]))
        threat_rows = [
            {"Rule": hit.get("rule_name", "")[:24], "Severity": hit.get("severity", "").upper(), "Technique": hit.get("technique", ""), "Source": hit.get("source", "")[:40]}
            for hit in threat_scan.get("findings", [])[:15]
        ]
        story.append(_table_from_dicts(threat_rows, ["Rule", "Severity", "Technique", "Source"], col_widths=[130, 60, 80, 200]))
        story.append(Spacer(1, 8))

    # --- Investigation Summary ---
    story.append(Paragraph("Investigation Summary", styles["SectionHeading"]))
    story.append(
        Paragraph(
            investigation_summary or "No summary notes provided.",
            styles["Normal"],
        )
    )

    doc.build(story)
    return output_path


if __name__ == "__main__":
    # Quick standalone test with dummy data
    path = generate_report(
        system_info={"Computer Name": "TEST-PC", "Current User": "tester"},
        browser_history={"Chrome": [], "Edge": []},
        usb_devices=[],
        event_logs=[],
        hash_result=None,
        investigation_summary="Test run.",
    )
    print(f"Report written to {path}")
