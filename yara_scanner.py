"""
yara_scanner.py
Lightweight forensic signature and threat scanner.
Detects webshells, ransomware indicators, reverse shells, memory injection patterns,
and known malicious hashes across target directories or uploaded evidence files.
"""

import hashlib
import os
import re

RULES = [
    {
        "id": "R001",
        "name": "WebShell_Generic_PHP_Execution",
        "severity": "critical",
        "tactic": "Persistence",
        "technique": "T1505.003",
        "patterns": [
            r"(?i)(eval\s*\(\s*base64_decode\s*\()",
            r"(?i)(assert\s*\(\s*\$_(POST|GET|REQUEST))",
            r"(?i)(system\s*\(\s*\$_(POST|GET|REQUEST))",
            r"(?i)(passthru\s*\(\s*\$_(POST|GET|REQUEST))",
            r"(?i)(shell_exec\s*\(\s*\$_(POST|GET|REQUEST))",
        ],
        "description": "PHP Webshell dynamic command execution backdoor",
    },
    {
        "id": "R002",
        "name": "WebShell_ChinaChopper_ASPX",
        "severity": "critical",
        "tactic": "Persistence",
        "technique": "T1505.003",
        "patterns": [
            r"(?i)(<%@\s*Page\s+Language\s*=\s*\"Jscript\"\s*%>.*eval\s*\(RequestItem\[)",
            r"(?i)(unsafe\s*\{\s*fixed\s*\(.*Process\.Start)",
            r"(?i)(System\.Diagnostics\.ProcessStartInfo\s*\(.*cmd\.exe)",
        ],
        "description": "China Chopper or ASPX Webshell command execution",
    },
    {
        "id": "R003",
        "name": "Ransomware_ShadowCopy_Tampering",
        "severity": "critical",
        "tactic": "Impact",
        "technique": "T1490",
        "patterns": [
            r"(?i)(vssadmin(\.exe)?\s+delete\s+shadows\s+/all\s+/quiet)",
            r"(?i)(wmic(\.exe)?\s+shadowcopy\s+delete)",
            r"(?i)(bcdedit(\.exe)?\s+/set\s+\{[a-z0-9\-]+\}\s+recoveryenabled\s+no)",
            r"(?i)(wbadmin(\.exe)?\s+delete\s+catalog\s+-quiet)",
        ],
        "description": "Ransomware recovery inhibition via Volume Shadow Copy deletion",
    },
    {
        "id": "R004",
        "name": "ReverseShell_PowerShell_TCP",
        "severity": "high",
        "tactic": "Execution",
        "technique": "T1059.001",
        "patterns": [
            r"(?i)(System\.Net\.Sockets\.TCPClient.*GetStream\(\))",
            r"(?i)(powershell.*-nop.*-w\s+hidden.*\.GetStream\(\))",
        ],
        "description": "PowerShell interactive TCP reverse shell",
    },
    {
        "id": "R005",
        "name": "CredentialAccess_LSASS_MiniDump",
        "severity": "critical",
        "tactic": "Credential Access",
        "technique": "T1003.001",
        "patterns": [
            r"(?i)(MiniDumpWriteDump.*lsass\.exe)",
            r"(?i)(sekurlsa::logonpasswords)",
            r"(?i)(lsadump::sam)",
            r"(?i)(privilege::debug)",
        ],
        "description": "Mimikatz LSASS memory dumping / credential harvesting artifact",
    },
    {
        "id": "R006",
        "name": "DefenseEvasion_AMSI_Bypass",
        "severity": "high",
        "tactic": "Defense Evasion",
        "technique": "T1562.001",
        "patterns": [
            r"(?i)(amsiInitFailed|AmsiScanBuffer)",
            r"(?i)(\[Ref\]\.Assembly\.GetType\('System\.Management\.Automation\.AmsiUtils'\))",
        ],
        "description": "AMSI memory patch / scan bypass artifact",
    },
    {
        "id": "R007",
        "name": "CommandAndControl_CobaltStrike_NamedPipe",
        "severity": "critical",
        "tactic": "Command and Control",
        "technique": "T1071.001",
        "patterns": [
            r"(?i)(\\\\.\\pipe\\msagent_[0-9a-f]+)",
            r"(?i)(\\\\.\\pipe\\status_[0-9a-f]+)",
            r"(?i)(\\\\.\\pipe\\postex_[0-9a-f]+)",
        ],
        "description": "Default Cobalt Strike beacon named pipe pattern",
    },
]

# Known malicious threat intel hashes (MD5 or SHA256)
MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Zero-length test",
    "cc5e608031d6837895e69de15ecad5d2e38c234a946b28b7600bbfa5c151fb4d": "Mimikatz v2.2.0 binary",
    "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022cf525448b37e2d": "WannaCry Ransomware binary",
    "73ce3465386ca55263294947f4ae50fa": "LaZagne Password Recovery",
}


def scan_buffer(data_bytes, source_label="buffer"):
    """
    Scans a bytes buffer against all rules and returns triggered findings.
    """
    findings = []
    text_content = data_bytes.decode("latin-1", errors="ignore")
    sha256 = hashlib.sha256(data_bytes).hexdigest()
    md5 = hashlib.md5(data_bytes).hexdigest()

    # Hash check
    if sha256.lower() in MALICIOUS_HASHES:
        findings.append({
            "rule_id": "HASH_HIT",
            "rule_name": f"Known_Malware_Hash_{MALICIOUS_HASHES[sha256.lower()]}",
            "severity": "critical",
            "tactic": "Impact",
            "technique": "T1204.002",
            "source": source_label,
            "description": f"File matched known threat intelligence hash: {MALICIOUS_HASHES[sha256.lower()]}",
            "matched_snippet": f"SHA256: {sha256}",
        })
    elif md5.lower() in MALICIOUS_HASHES:
        findings.append({
            "rule_id": "HASH_HIT",
            "rule_name": f"Known_Malware_Hash_{MALICIOUS_HASHES[md5.lower()]}",
            "severity": "critical",
            "tactic": "Impact",
            "technique": "T1204.002",
            "source": source_label,
            "description": f"File matched known threat intelligence hash: {MALICIOUS_HASHES[md5.lower()]}",
            "matched_snippet": f"MD5: {md5}",
        })

    for rule in RULES:
        for pat in rule["patterns"]:
            match = re.search(pat, text_content)
            if match:
                snippet = match.group(0)[:120]
                findings.append({
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "tactic": rule["tactic"],
                    "technique": rule["technique"],
                    "source": source_label,
                    "description": rule["description"],
                    "matched_snippet": snippet,
                })
                break  # Don't duplicate matches for the same rule

    return findings


def scan_directory(directory_path, max_files=100, max_size_mb=10):
    """
    Scans a folder or evidence directory for malicious signatures and file IOCs.
    """
    all_findings = []
    scanned_count = 0

    if not os.path.exists(directory_path):
        return {"scanned_count": 0, "findings": []}

    for root, _, files in os.walk(directory_path):
        for f in files:
            if scanned_count >= max_files:
                break
            f_path = os.path.join(root, f)
            try:
                sz = os.path.getsize(f_path)
                if sz > max_size_mb * 1024 * 1024 or sz == 0:
                    continue

                with open(f_path, "rb") as fh:
                    data = fh.read()

                hits = scan_buffer(data, source_label=f_path)
                all_findings.extend(hits)
                scanned_count += 1
            except Exception:
                continue

    return {
        "scanned_count": scanned_count,
        "findings": all_findings,
        "total_hits": len(all_findings),
    }


def print_scan_results(scan_data):
    """Prints a console summary of signature scanning results."""
    print("Threat Signature & YARA Scanner")
    print("--------------------------------")
    print(f"  Files Scanned: {scan_data.get('scanned_count', 0)}")
    print(f"  Threat Hits  : {scan_data.get('total_hits', 0)}")

    findings = scan_data.get("findings", [])
    if findings:
        print("\n  [!] Detected Threat Signatures:")
        for hit in findings[:10]:
            print(f"    [{hit['severity'].upper()}] {hit['rule_name']} ({hit['technique']})")
            print(f"        Source: {hit['source']}")
            print(f"        Match : {hit['matched_snippet']}")
    else:
        print("  No malicious signatures or webshell patterns detected.")
    print()
