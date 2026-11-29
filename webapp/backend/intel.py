"""
webapp/backend/intel.py
Detection engine layered on top of the toolkit's collectors.

Turns raw artifacts into *explainable* findings:

  - Every detection carries a MITRE ATT&CK tactic + technique, a severity,
    the exact evidence rows that triggered it, and a recommended next step.
  - Cross-artifact correlations (correlation.py) are mapped to ATT&CK too.
  - A multi-stage rule recognises the classic insider-exfiltration chain
    (sensitive file access -> staging/transfer -> cleanup).
  - Case-specific IOCs (ip / domain / filename / hash / string) are matched
    against every artifact.
  - A transparent risk score (0-100) is computed with diminishing returns so
    that ten low findings never outrank one critical finding.

All of this is heuristic triage support, not a verdict - every finding links
back to the underlying evidence so the analyst can confirm it.
"""

import ipaddress
import json
import math
import re
from collections import Counter

from correlation import FILE_TRANSFER_DOMAINS
from ml_detector import decode_encoded_commands, run_ml_analysis

SEVERITY_WEIGHT = {"critical": 25, "high": 14, "medium": 7, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

TACTICS = [
    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
    "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration", "Impact",
]

LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
    "msbuild.exe", "installutil.exe",
}
SYSTEM_BINARIES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe",
}
SUSPICIOUS_PATHS = ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\programdata\\", "\\appdata\\roaming\\", "\\windows\\tasks\\")
BAD_PORTS = {4444, 1337, 31337, 5555, 6667, 8888, 9999, 1234}
TOR_PORTS = {9001, 9030, 9050, 9150}
RISKY_TLDS = (".top", ".xyz", ".tk", ".pw", ".cc", ".click", ".work", ".gq", ".ml")
PASTE_DOMAINS = ("pastebin.com", "paste.ee", "hastebin.com", "ghostbin", "anonfiles", "transfer.sh")
SENSITIVE_FILE_RE = re.compile(
    r"(confidential|password|passwd|salary|salaries|payroll|secret|\.kdbx|\.pfx|\.pem|id_rsa|"
    r"\bssn\b|customer|financ|merger|source[_ -]?code|credentials)", re.I)

# name fragment -> (tactic, technique id, technique name, severity, title)
TOOLS = {
    "mimikatz": ("Credential Access", "T1003.001", "OS Credential Dumping: LSASS Memory", "critical", "Credential-dumping tool present"),
    "lazagne": ("Credential Access", "T1555", "Credentials from Password Stores", "high", "Password-recovery tool present"),
    "procdump": ("Credential Access", "T1003.001", "OS Credential Dumping: LSASS Memory", "medium", "Process-dump utility present (dual-use)"),
    "psexec": ("Lateral Movement", "T1569.002", "System Services: Service Execution", "high", "PsExec remote-execution tool present"),
    "rclone": ("Exfiltration", "T1567.002", "Exfiltration to Cloud Storage", "high", "rclone cloud-sync tool present"),
    "megasync": ("Exfiltration", "T1567.002", "Exfiltration to Cloud Storage", "medium", "MEGA sync client present"),
    "anydesk": ("Command and Control", "T1219", "Remote Access Software", "medium", "Remote-access software present"),
    "teamviewer": ("Command and Control", "T1219", "Remote Access Software", "medium", "Remote-access software present"),
    "ngrok": ("Command and Control", "T1572", "Protocol Tunneling", "high", "Tunnelling tool present"),
    "tor browser": ("Command and Control", "T1090.003", "Multi-hop Proxy", "medium", "Tor browser present"),
    "nmap": ("Discovery", "T1046", "Network Service Discovery", "medium", "Network scanner present"),
    "advanced ip scanner": ("Discovery", "T1046", "Network Service Discovery", "medium", "Network scanner present"),
    "sharphound": ("Discovery", "T1087.002", "Account Discovery: Domain Account", "high", "AD enumeration tool present"),
    "bloodhound": ("Discovery", "T1087.002", "Account Discovery: Domain Account", "high", "AD enumeration tool present"),
    "cobaltstrike": ("Command and Control", "T1071.001", "Application Layer Protocol", "critical", "Cobalt Strike indicator"),
}

CORRELATION_MAP = {
    "USB followed by file/browser activity": ("Exfiltration", "T1052.001", "Exfiltration over Physical Medium: USB", "medium"),
    "File-transfer site visit near USB activity": ("Exfiltration", "T1567.002", "Exfiltration to Cloud Storage", "high"),
    "USB activity followed by file deletion": ("Defense Evasion", "T1070.004", "Indicator Removal: File Deletion", "high"),
    "Failed login(s) followed by a successful login": ("Credential Access", "T1110", "Brute Force", "high"),
}


def _det(title, severity, tactic, tid, tname, description, recommendation="", evidence=None, time=None, source="rule"):
    return {
        "title": title, "severity": severity, "tactic": tactic, "technique_id": tid,
        "technique_name": tname, "description": description, "recommendation": recommendation,
        "evidence": evidence or [], "time": time, "source": source,
    }


def _ev(artifact, summary):
    return {"artifact": artifact, "summary": str(summary)[:300]}


def _norm(path):
    return (path or "").lower().replace("/", "\\")


def _in_susp_path(path):
    p = _norm(path)
    return any(s in p for s in SUSPICIOUS_PATHS)


def _entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _hour(ts):
    m = re.search(r"[ T](\d{2}):\d{2}", ts or "")
    return int(m.group(1)) if m else None


def _as_list(v):
    return v if isinstance(v, list) else []


# --------------------------------------------------------------------- rule groups

def _process_rules(procs):
    out = []
    for p in _as_list(procs):
        name = (p.get("name") or "").lower()
        exe = p.get("exe") or ""
        cmd = p.get("cmdline") or ""
        label = f"PID {p.get('pid')} {p.get('name')} - {cmd or exe}"
        t = p.get("started")
        if re.search(r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", cmd, re.I) or (re.search(r"-w(indowstyle)?\s+hidden", cmd, re.I) and "powershell" in name):
            decoded = decode_encoded_commands(cmd)
            decoded_note = f" Decoded payload: \"{decoded[0]['decoded_text'][:180]}\"." if decoded else ""
            out.append(_det("Obfuscated / hidden PowerShell execution", "high", "Execution", "T1059.001", "Command and Scripting Interpreter: PowerShell",
                            f"{p.get('name')} was launched with an encoded or hidden-window command line, a common way to conceal script content.{decoded_note}",
                            "Decode the command and review the parent process and network activity around its start time.", [_ev("running-processes", label)], t))
        if re.search(r"(invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|certutil.*-urlcache|bitsadmin.*/transfer)", cmd, re.I):
            out.append(_det("Download cradle / ingress tool transfer", "high", "Command and Control", "T1105", "Ingress Tool Transfer",
                            "A process command line fetches remote content - typical of staged payload delivery.",
                            "Identify the remote host in the command line and check it against DNS and network evidence.", [_ev("running-processes", label)], t))
        if name in SYSTEM_BINARIES:
            e = _norm(exe)
            if e and e != "unknown" and "\\windows\\" not in e:
                out.append(_det(f"Possible masquerading: {p.get('name')} outside Windows directory", "high", "Defense Evasion", "T1036.005", "Masquerading: Match Legitimate Name or Location",
                                f"{p.get('name')} is a core Windows binary but this instance runs from '{exe}'.",
                                "Hash the executable, compare to a known-good copy and review its network connections.", [_ev("running-processes", label)], t))
        elif exe and exe != "Unknown" and _in_susp_path(exe) and name not in LOLBINS:
            out.append(_det("Process running from user-writable location", "medium", "Execution", "T1204.002", "User Execution: Malicious File",
                            f"{p.get('name')} executes from '{exe}', a location legitimate software rarely runs from.",
                            "Verify the publisher/signature and how the file arrived on disk.", [_ev("running-processes", label)], t))
    return out


def _is_external(ip):
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast)
    except ValueError:
        return False


def _network_rules(conns, procs):
    out = []
    suspicious_names = {(p.get("name") or "").lower() for p in _as_list(procs)
                        if (p.get("name") or "").lower() in SYSTEM_BINARIES and _in_susp_path(p.get("exe"))}
    for c in _as_list(conns):
        remote = c.get("remote_addr") or ""
        if ":" not in remote:
            continue
        ip, _, port = remote.rpartition(":")
        if not _is_external(ip):
            continue
        try:
            port = int(port)
        except ValueError:
            continue
        pname = (c.get("process_name") or "").lower()
        label = f"{c.get('process_name')} (PID {c.get('pid')}) -> {remote} [{c.get('status')}]"
        if port in BAD_PORTS:
            out.append(_det(f"Connection to known-bad port {port}", "high", "Command and Control", "T1571", "Non-Standard Port",
                            f"{c.get('process_name')} connected to an external host on port {port}, frequently used by reverse shells and C2 frameworks.",
                            "Block/inspect the destination and capture the process memory if still running.", [_ev("network-connections", label)]))
        elif port in TOR_PORTS:
            out.append(_det("Possible Tor traffic", "medium", "Command and Control", "T1090.003", "Multi-hop Proxy",
                            f"External connection on port {port}, commonly used by Tor relays.", "Check for Tor Browser / tor.exe.", [_ev("network-connections", label)]))
        elif pname in LOLBINS or pname in suspicious_names:
            out.append(_det(f"{c.get('process_name')} holds an external connection", "high", "Command and Control", "T1071.001", "Application Layer Protocol: Web",
                            "A scripting/system-binary process (or one running from an unusual path) has an outbound connection - atypical for normal use.",
                            "Correlate with process command line and DNS cache.", [_ev("network-connections", label)]))
    return out


def _dns_rules(dns):
    out = []
    for r in _as_list(dns):
        host = (r.get("hostname") or "").lower().rstrip(".")
        if not host:
            continue
        labels = host.split(".")
        longest = max(labels, key=len)
        if any(d in host for d in FILE_TRANSFER_DOMAINS):
            out.append(_det(f"Resolved file-sharing service: {host}", "low", "Exfiltration", "T1567.002", "Exfiltration to Cloud Storage",
                            "The host looked up a cloud file-transfer domain. Common and often benign - significant mainly alongside other signals.",
                            "Check browser history and USB activity around the lookup.", [_ev("dns-cache", host)]))
        if any(d in host for d in PASTE_DOMAINS):
            out.append(_det(f"Resolved paste/anonymous-share site: {host}", "medium", "Exfiltration", "T1567", "Exfiltration Over Web Service",
                            "Paste and anonymous upload sites are used to leak data or stage payloads.", "Review browser history for uploads.", [_ev("dns-cache", host)]))
        if len(longest) >= 12 and _entropy(longest) > 3.3 and (host.endswith(RISKY_TLDS) or len(longest) >= 18):
            out.append(_det(f"High-entropy domain (possible DGA): {host}", "high", "Command and Control", "T1568.002", "Dynamic Resolution: Domain Generation Algorithms",
                            f"'{longest}' looks machine-generated (entropy {_entropy(longest):.1f}) and uses a low-reputation TLD pattern.",
                            "Query threat-intel for the domain and find the process that resolved it.", [_ev("dns-cache", host)]))
        if len(host) > 60:
            out.append(_det("Unusually long DNS name (tunnelling?)", "medium", "Command and Control", "T1071.004", "Application Layer Protocol: DNS",
                            "Very long hostnames can carry encoded data (DNS tunnelling).", "Inspect the query and its resolver.", [_ev("dns-cache", host)]))
    return out


def _browser_rules(browser):
    out = []
    for br, entries in (browser or {}).items() if isinstance(browser, dict) else []:
        for e in _as_list(entries):
            url = (e.get("url") or "")
            low = url.lower()
            t = e.get("visit_time")
            if any(d in low for d in FILE_TRANSFER_DOMAINS):
                out.append(_det("Visit to file-transfer / cloud-storage site", "low", "Exfiltration", "T1567.002", "Exfiltration to Cloud Storage",
                                "A file-sharing service was visited. Benign on its own; meaningful with USB activity or sensitive-file access.",
                                "Check what was uploaded (page title, downloads, recent files).", [_ev(f"browser:{br}", url)], t))
            if re.search(r"\.(exe|msi|ps1|bat|vbs|scr|hta)(\?|$)", low) or re.search(r"(rclone|mimikatz|anydesk|torproject|psexec|ngrok)", low):
                out.append(_det("Download of executable / dual-use tool", "medium", "Execution", "T1204", "User Execution",
                                "The browser fetched an executable or a known dual-use tool.", "Locate the downloaded file and hash it.", [_ev(f"browser:{br}", url)], t))
            if ".onion" in low:
                out.append(_det("Visit to .onion address", "high", "Command and Control", "T1090.003", "Multi-hop Proxy",
                                "A Tor hidden-service address appears in browser history.", "Confirm Tor Browser usage and context.", [_ev(f"browser:{br}", url)], t))
    return out


def _event_rules(events):
    out = []
    evs = _as_list(events)
    failed = sorted([e for e in evs if e.get("event_id") == 4625], key=lambda e: e.get("time_generated", ""))
    ok = [e for e in evs if e.get("event_id") == 4624]
    if len(failed) >= 3:
        out.append(_det(f"{len(failed)} failed logons recorded", "medium", "Credential Access", "T1110", "Brute Force",
                        "Multiple failed authentication events were recorded.", "Identify the target account and source of the attempts.",
                        [_ev("event-logs", f"4625 at {e.get('time_generated')}") for e in failed[:6]], failed[0].get("time_generated")))
        last_fail = failed[-1].get("time_generated", "")
        later = [e for e in ok if e.get("time_generated", "") >= last_fail]
        if later:
            out.append(_det("Successful logon after repeated failures", "high", "Credential Access", "T1110.001", "Brute Force: Password Guessing",
                            "A successful logon followed a burst of failures, which can indicate a guessed password.", "Confirm with the account owner who logged in.",
                            [_ev("event-logs", f"4625 x{len(failed)}"), _ev("event-logs", f"4624 at {later[0].get('time_generated')}")], later[0].get("time_generated")))
    for e in ok:
        h = _hour(e.get("time_generated"))
        if h is not None and 1 <= h < 5:
            out.append(_det("Logon during odd hours", "low", "Initial Access", "T1078", "Valid Accounts",
                            "Interactive logon between 01:00 and 05:00.", "Check whether the user normally works at this time.", [_ev("event-logs", f"4624 at {e.get('time_generated')}")], e.get("time_generated")))
    table = {
        1102: ("Security audit log cleared", "critical", "Defense Evasion", "T1070.001", "Indicator Removal: Clear Windows Event Logs", "Clearing the audit log is a strong anti-forensic signal."),
        4720: ("New local user account created", "high", "Persistence", "T1136.001", "Create Account: Local Account", "A new account can provide persistent access."),
        4732: ("User added to privileged local group", "high", "Privilege Escalation", "T1098", "Account Manipulation", "Group-membership change - confirm it was authorised."),
        7045: ("New service installed", "high", "Persistence", "T1543.003", "Create or Modify System Process: Windows Service", "Services run with high privilege and survive reboot."),
        4698: ("Scheduled task created", "medium", "Persistence", "T1053.005", "Scheduled Task/Job: Scheduled Task", "Tasks are a common persistence mechanism."),
    }
    for e in evs:
        if e.get("event_id") in table:
            title, sev, tac, tid, tname, desc = table[e["event_id"]]
            out.append(_det(title, sev, tac, tid, tname, desc, "Verify against change records; preserve the raw .evtx.", [_ev("event-logs", f"{e['event_id']} {e.get('description')} at {e.get('time_generated')}")], e.get("time_generated")))
    return out


def _file_rules(recycle, recent):
    out = []
    rb = sorted(_as_list(recycle), key=lambda r: r.get("deleted_time", ""))
    for i, r in enumerate(rb):
        window = [x for x in rb[i:] if x.get("deleted_time", "") [:13] == r.get("deleted_time", "")[:13]]
        if len(window) >= 5 and not any(d["title"].startswith("Bulk") for d in out):
            out.append(_det(f"Bulk deletion: {len(window)} files in one hour", "medium", "Defense Evasion", "T1070.004", "Indicator Removal: File Deletion",
                            "Many files were sent to the Recycle Bin in a short span.", "Review what was deleted and whether it relates to other activity.",
                            [_ev("recycle-bin", w.get("original_path")) for w in window[:6]], r.get("deleted_time")))
    for r in rb:
        if SENSITIVE_FILE_RE.search(r.get("original_path", "")):
            out.append(_det("Sensitive-looking file deleted", "medium", "Defense Evasion", "T1070.004", "Indicator Removal: File Deletion",
                            "A file whose name suggests sensitive content was deleted.", "Recover from Recycle Bin / shadow copies and review.", [_ev("recycle-bin", r.get("original_path"))], r.get("deleted_time")))
    hits = [f for f in _as_list(recent) if SENSITIVE_FILE_RE.search(f.get("target_path", "") + " " + f.get("shortcut_name", ""))]
    if hits:
        out.append(_det(f"{len(hits)} sensitive-looking file(s) opened", "medium", "Collection", "T1005", "Data from Local System",
                        "Recently-opened files include names associated with confidential data.", "Determine whether access was part of normal duties.",
                        [_ev("recent-files", f"{h.get('target_path')} at {h.get('accessed_time')}") for h in hits[:8]], hits[0].get("accessed_time")))
    return out


def _persistence_rules(autoruns, tasks):
    out = []
    for a in _as_list(autoruns):
        cmd = a.get("command") or ""
        if re.search(r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", cmd, re.I):
            out.append(_det(f"Autorun launches encoded PowerShell: {a.get('name')}", "critical", "Persistence", "T1547.001", "Boot or Logon Autostart: Registry Run Keys",
                            "A startup entry executes an encoded command.", "Disable the entry after imaging; decode the payload.", [_ev("autoruns", f"{a.get('name')} -> {cmd}")]))
        elif _in_susp_path(cmd):
            out.append(_det(f"Autorun points to user-writable path: {a.get('name')}", "high", "Persistence", "T1547.001", "Boot or Logon Autostart: Registry Run Keys",
                            "Startup entries normally point into Program Files / System32, not temp, public or roaming folders.", "Hash the target and review how it was created.", [_ev("autoruns", f"{a.get('name')} -> {cmd}")]))
    for t in _as_list(tasks):
        name = t.get("task_name") or ""
        if "system" in (t.get("run_as") or "").lower() and not name.lower().startswith("\\microsoft") and not (t.get("author") or "").lower().startswith("microsoft"):
            out.append(_det(f"Non-Microsoft task running as SYSTEM: {name}", "medium", "Persistence", "T1053.005", "Scheduled Task/Job: Scheduled Task",
                            f"Task authored by '{t.get('author')}' runs with SYSTEM privileges.", "Export the task XML and inspect its action.", [_ev("scheduled-tasks", f"{name} | author={t.get('author')} | run_as={t.get('run_as')}")]))
    return out


def _tool_rules(evidence):
    sources = []
    for p in _as_list(evidence.get("prefetch")):
        sources.append(("prefetch", p.get("program", ""), p.get("last_run")))
    for p in _as_list(evidence.get("installed-programs")):
        sources.append(("installed-programs", p.get("name", ""), p.get("install_date")))
    for p in _as_list(evidence.get("running-processes")):
        sources.append(("running-processes", f"{p.get('name', '')} {p.get('exe', '')}", p.get("started")))
    seen, out = set(), []
    for art, text, t in sources:
        low = text.lower()
        for frag, (tac, tid, tname, sev, title) in TOOLS.items():
            if frag in low and (frag, art) not in seen:
                seen.add((frag, art))
                out.append(_det(title, sev, tac, tid, tname, f"'{text.strip()}' matches a known offensive/dual-use tool ({frag}).",
                                "Establish whether the tool is authorised and who ran it.", [_ev(art, text.strip())], t))
    return out


NON_STORAGE_USB = re.compile(r"(receiver|keyboard|mouse|hub|hid|webcam|camera|headset|bluetooth|audio|printer)", re.I)


def _usb_rules(usb):
    return [_det(f"Removable storage connected: {d.get('device_name')}", "low", "Exfiltration", "T1052.001", "Exfiltration over Physical Medium: USB",
                 f"Vendor {d.get('vendor')}, serial/instance {d.get('serial_instance', 'n/a')}.", "Check whether the device is company-issued and what was copied.",
                 [_ev("usb-history", f"{d.get('device_name')} ({d.get('vendor')}) last connected {d.get('last_connected')}")], d.get("last_connected"))
            for d in _as_list(usb) if not NON_STORAGE_USB.search(d.get("device_name") or "")]


def _powershell_history_rules(ps_data):
    out = []
    if not ps_data:
        return out
    suspicious = ps_data.get("suspicious", []) if isinstance(ps_data, dict) else []
    for item in suspicious:
        cmd = item.get("command", "")
        user = item.get("user", "Unknown")
        ts = item.get("timestamp")
        reasons = item.get("reasons", [])
        sev = "critical" if any("Credential" in r or "Shadow" in r or "Registry" in r for r in reasons) else "high"
        tactic = "Defense Evasion"
        tid = "T1059.001"
        tname = "Command and Scripting Interpreter: PowerShell"
        for r in reasons:
            if "Credential" in r:
                tactic, tid, tname = "Credential Access", "T1003.002", "Security Account Manager"
            elif "Shadow" in r:
                tactic, tid, tname = "Impact", "T1490", "Inhibit System Recovery"
            elif "Antivirus" in r:
                tactic, tid, tname = "Defense Evasion", "T1562.001", "Impair Defenses"
            elif "cradle" in r.lower():
                tactic, tid, tname = "Command and Control", "T1105", "Ingress Tool Transfer"

        out.append(_det(f"Suspicious PowerShell Command by {user}", sev, tactic, tid, tname,
                        f"Detected suspicious command line execution in PSReadLine history: {cmd[:150]}",
                        "Review execution context, surrounding history, and parent process lineage.",
                        [_ev("powershell-history", f"[{user}] {cmd}")], ts))
    return out


def _file_carver_rules(carve_data):
    out = []
    if not carve_data:
        return out
    rb = carve_data.get("recycle_bin_recovered", []) if isinstance(carve_data, dict) else []
    for item in rb:
        orig_p = item.get("original_path", "")
        if SENSITIVE_FILE_RE.search(orig_p):
            out.append(_det(f"Deleted sensitive file in Recycle Bin: {orig_p}", "high", "Defense Evasion",
                            "T1070.004", "Indicator Removal: File Deletion",
                            f"Deleted file '{orig_p}' ({item.get('original_size_bytes')} bytes) recovered from Recycle Bin index.",
                            "Examine whether the deletion was intended to destroy evidence.",
                            [_ev("file-carver", f"{orig_p} deleted {item.get('deleted_timestamp')}")],
                            item.get("deleted_timestamp")))

    carved = carve_data.get("carved_files", []) if isinstance(carve_data, dict) else []
    for c in carved:
        if c.get("type") == "PE Executable":
            out.append(_det(f"Carved hidden/unallocated executable: {c.get('name')}", "high", "Execution",
                            "T1204.002", "User Execution: Malicious File",
                            f"Carved {c.get('size_bytes')} bytes Windows PE executable from offset 0x{c.get('offset', 0):08X}.",
                            "Perform dynamic analysis and submit hash to threat intelligence.",
                            [_ev("file-carver", f"{c.get('name')} SHA256: {c.get('sha256')}")]))
    return out


def _lnk_rules(lnk_data):
    out = []
    if not lnk_data:
        return out
    items = lnk_data.get("items", []) if isinstance(lnk_data, dict) else []
    for item in items:
        tgt = item.get("target_path", "")
        dtype = item.get("drive_type", "")
        ts = item.get("lnk_timestamp")
        if "REMOVABLE" in dtype:
            out.append(_det(f"Shortcut executed from Removable USB: {item.get('lnk_filename')}", "medium",
                            "Exfiltration", "T1052.001", "Exfiltration over Physical Medium: USB",
                            f"LNK file links to removable storage path: {tgt} (Serial: {item.get('volume_serial')})",
                            "Verify files transferred to or from this external volume.",
                            [_ev("lnk-files", f"{item.get('lnk_filename')} -> {tgt}")], ts))
        if _in_susp_path(tgt):
            out.append(_det(f"Shortcut targets user-writable directory: {item.get('lnk_filename')}", "low",
                            "Persistence", "T1547.009", "Boot or Logon Autostart Execution: Shortcut Modification",
                            f"Shortcut targets file located in suspicious path: {tgt}",
                            "Investigate how the shortcut and target file were placed.",
                            [_ev("lnk-files", f"{item.get('lnk_filename')} -> {tgt}")], ts))
    return out


def _threat_scanner_rules(threat_data):
    out = []
    if not threat_data:
        return out
    findings = threat_data.get("findings", []) if isinstance(threat_data, dict) else []
    for hit in findings:
        out.append(_det(f"Signature Detection: {hit.get('rule_name')}", hit.get("severity", "high"),
                        hit.get("tactic", "Impact"), hit.get("technique", "T1204"),
                        hit.get("rule_name"), hit.get("description", "Threat signature detected in evidence"),
                        "Isolate the affected file and cross-check matches against network traffic.",
                        [_ev("threat-scanner", f"{hit.get('source')}: {hit.get('matched_snippet')}")]))
    return out


def _merge(dets):
    """Collapse detections that share title/technique/source into one with pooled evidence."""
    merged = {}
    for d in dets:
        key = (d["title"], d["technique_id"], d["source"])
        if key not in merged:
            merged[key] = d
            continue
        m = merged[key]
        m["evidence"] += [e for e in d["evidence"] if e not in m["evidence"]]
        if d.get("time") and (not m.get("time") or d["time"] < m["time"]):
            m["time"] = d["time"]
    return list(merged.values())


# --------------------------------------------------------------------- IOCs

def _rows(evidence):
    """Yield (artifact, row_dict) for every record in every artifact."""
    for art, data in evidence.items():
        if isinstance(data, list):
            for r in data:
                yield art, r
        elif isinstance(data, dict):
            vals = list(data.values())
            if vals and all(isinstance(v, list) for v in vals):  # browser-history shape
                for k, lst in data.items():
                    for r in lst:
                        yield f"{art}:{k}", r
            else:
                yield art, data


def match_iocs(evidence, iocs):
    matches = []
    if not iocs:
        return matches
    rows = [(a, r, json.dumps(r, default=str).lower()) for a, r in _rows(evidence)]
    for ioc in iocs:
        needle = ioc["value"].strip().lower()
        if not needle:
            continue
        for art, row, text in rows:
            if needle in text:
                matches.append({"ioc": ioc, "artifact": art, "preview": json.dumps(row, default=str)[:240]})
    return matches


def _ioc_detections(matches):
    seen, out = set(), []
    for m in matches:
        key = (m["ioc"]["id"], m["artifact"])
        if key in seen:
            continue
        seen.add(key)
        out.append(_det(f"IOC match: {m['ioc']['kind']} '{m['ioc']['value']}'", "critical", "Command and Control", "T1071", "Application Layer Protocol",
                        m["ioc"].get("note") or "An analyst-defined indicator of compromise appears in this artifact.", "Pivot on this indicator across other hosts.",
                        [_ev(m["artifact"], m["preview"])], source="ioc"))
    return out


# --------------------------------------------------------------------- orchestration

def _chain_rule(dets):
    titles = " ".join(d["title"].lower() for d in dets)
    staged = any(d["technique_id"] == "T1005" for d in dets)
    transfer = any(d["technique_id"] in ("T1052.001", "T1567.002") for d in dets) or "rclone" in titles
    cleanup = any(d["technique_id"] in ("T1070.001", "T1070.004") for d in dets)
    if staged and transfer and cleanup:
        return [_det("Multi-stage data exfiltration pattern", "critical", "Exfiltration", "T1048", "Exfiltration Over Alternative Protocol",
                     "Sensitive-file access, a transfer channel (USB / cloud storage / sync tool) and cleanup or log-clearing were all observed on the same host.",
                     "Treat as a potential incident: isolate the host, preserve volatile data, and escalate per policy.",
                     [_ev("analysis", "T1005 collection + transfer channel + T1070 cleanup")], source="chain")]
    return []


def compute_risk(dets):
    raw = sum(SEVERITY_WEIGHT[d["severity"]] for d in dets)
    score = round(100 * (1 - math.exp(-raw / 60)))
    level = "Low" if score < 15 else "Medium" if score < 40 else "High" if score < 70 else "Critical"
    counts = Counter(d["severity"] for d in dets)
    return {"score": score, "level": level, "raw_points": raw, "counts": {s: counts.get(s, 0) for s in SEVERITY_ORDER}}


def build_narrative(dets):
    steps = []
    seen = set()
    for d in sorted(dets, key=lambda d: (TACTICS.index(d["tactic"]) if d["tactic"] in TACTICS else 99, d.get("time") or "")):
        if d["severity"] in ("info", "low") or (d["tactic"], d["technique_id"]) in seen:
            continue
        seen.add((d["tactic"], d["technique_id"]))
        steps.append({"tactic": d["tactic"], "technique_id": d["technique_id"], "title": d["title"], "severity": d["severity"], "time": d.get("time")})
    return steps


def analyze(evidence, correlations=None, iocs=None, timeline_rows=None):
    dets = []
    dets += _process_rules(evidence.get("running-processes"))
    dets += _network_rules(evidence.get("network-connections"), evidence.get("running-processes"))
    dets += _dns_rules(evidence.get("dns-cache"))
    dets += _browser_rules(evidence.get("browser-history"))
    dets += _event_rules(evidence.get("event-logs"))
    dets += _file_rules(evidence.get("recycle-bin"), evidence.get("recent-files"))
    dets += _persistence_rules(evidence.get("autoruns"), evidence.get("scheduled-tasks"))
    dets += _tool_rules(evidence)
    dets += _usb_rules(evidence.get("usb-history"))
    dets += _powershell_history_rules(evidence.get("powershell-history"))
    dets += _file_carver_rules(evidence.get("file-carver"))
    dets += _lnk_rules(evidence.get("lnk-files"))
    dets += _threat_scanner_rules(evidence.get("threat-scanner"))

    for f in correlations or []:
        tac, tid, tname, sev = CORRELATION_MAP.get(f["pattern"], ("Collection", "T1005", "Data from Local System", "medium"))
        dets.append(_det(f["pattern"], sev, tac, tid, tname, f["description"], "Review the correlated events in the timeline.",
                         [_ev(e["category"], f"{e['time_str']} {e['detail']}") for e in f["events"][:8]], f["events"][0]["time_str"], source="correlation"))

    ioc_matches = match_iocs(evidence, iocs or [])
    dets += _ioc_detections(ioc_matches)

    ml_results = run_ml_analysis(evidence, timeline_rows=timeline_rows, existing_iocs=iocs)
    for anom in ml_results.get("anomalies", []):
        dets.append(_det(
            anom["title"], anom["severity"], anom["tactic"], anom["technique_id"],
            anom["technique_name"], anom["description"], anom["recommendation"],
            anom["evidence"], anom.get("time"), source="ml",
        ))

    dets = _merge(dets)
    dets += _chain_rule(dets)

    for i, d in enumerate(sorted(dets, key=lambda d: (SEVERITY_ORDER.index(d["severity"]), d.get("time") or "")), 1):
        d["id"] = f"D{i:03d}"
    dets.sort(key=lambda d: d["id"])

    by_tactic = {}
    for d in dets:
        t = by_tactic.setdefault(d["tactic"], {"tactic": d["tactic"], "count": 0, "max_severity": "info", "techniques": {}})
        t["count"] += 1
        if SEVERITY_ORDER.index(d["severity"]) < SEVERITY_ORDER.index(t["max_severity"]):
            t["max_severity"] = d["severity"]
        tech = t["techniques"].setdefault(d["technique_id"], {"id": d["technique_id"], "name": d["technique_name"], "count": 0, "severity": "info"})
        tech["count"] += 1
        if SEVERITY_ORDER.index(d["severity"]) < SEVERITY_ORDER.index(tech["severity"]):
            tech["severity"] = d["severity"]
    matrix = [{**by_tactic[t], "techniques": list(by_tactic[t]["techniques"].values())} if t in by_tactic
              else {"tactic": t, "count": 0, "max_severity": None, "techniques": []} for t in TACTICS]

    ml_meta = {k: v for k, v in ml_results.items() if k != "anomalies"}
    return {"detections": dets, "risk": compute_risk(dets), "matrix": matrix,
            "narrative": build_narrative(dets), "ioc_matches": ioc_matches, "ml": ml_meta}


def export_stix_bundle(case, dets, evidence=None):
    """
    Exports case findings, detected attack patterns, and IOCs in standard STIX 2.1 JSON bundle format.
    """
    import uuid
    from datetime import datetime, timezone

    bundle_id = f"bundle--{uuid.uuid4()}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    objects = []
    report_id = f"report--{uuid.uuid4()}"
    obj_refs = []

    identity_id = f"identity--{uuid.uuid4()}"
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now_iso,
        "modified": now_iso,
        "name": "Digital Forensics Toolkit",
        "identity_class": "system",
    })

    for d in dets:
        ap_id = f"attack-pattern--{uuid.uuid4()}"
        obj_refs.append(ap_id)
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now_iso,
            "modified": now_iso,
            "name": d["title"],
            "description": d.get("description", ""),
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": d.get("technique_id", "T1000"),
                    "url": f"https://attack.mitre.org/techniques/{d.get('technique_id', '').replace('.', '/')}"
                }
            ],
            "kill_chain_phases": [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": d.get("tactic", "").lower().replace(" ", "-")
                }
            ],
            "custom_properties": {
                "x_severity": d.get("severity", "medium"),
                "x_recommendation": d.get("recommendation", "")
            }
        })

    case_name = case.get("name", "Investigation Case") if isinstance(case, dict) else "Investigation Case"
    case_desc = case.get("description", "") if isinstance(case, dict) else ""

    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": now_iso,
        "modified": now_iso,
        "name": f"DFIR Investigation: {case_name}",
        "description": case_desc,
        "published": now_iso,
        "report_types": ["investigation-report", "incident-report"],
        "object_refs": obj_refs + [identity_id]
    })

    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects
    }
