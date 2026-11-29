"""
dns_cache.py
Lists the current DNS resolver cache via `ipconfig /displaydns`.

This shows domains the machine has recently resolved - useful because it can
reveal contacted domains even after browser history has been cleared (DNS
cache is separate from browser history, and covers non-browser traffic too).

No extra Python dependencies needed - ipconfig ships with Windows. The cache
is cleared on reboot and has a limited size, so this is a point-in-time
snapshot, not a long-term log.
"""

import re
import subprocess
import sys

RECORD_NAME_RE = re.compile(r"^\s*Record Name\s*\.*\s*:\s*(.+)$")
RECORD_TYPE_RE = re.compile(r"^\s*Record Type\s*\.*\s*:\s*(.+)$")
TTL_RE = re.compile(r"^\s*Time To Live\s*\.*\s*:\s*(.+)$")
DATA_RE = re.compile(r"^\s*(?:A \(Host\) Record|CNAME Record|AAAA Record)\s*\.*\s*:\s*(.+)$")


def get_dns_cache(limit=300):
    """
    Returns a list of dicts:
        {"hostname": ..., "record_type": ..., "ttl": ..., "data": ...}
    """
    entries = []

    if sys.platform != "win32":
        print("[!] DNS cache collection requires Windows. Skipping.")
        return entries

    try:
        result = subprocess.run(
            ["ipconfig", "/displaydns"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        print(f"[!] Could not run ipconfig: {e}")
        return entries

    if result.returncode != 0:
        err = result.stderr.strip() or result.stdout.strip()
        if "elevation" in err.lower() or "administrator" in err.lower():
            print("[!] DNS cache requires Administrator privileges on Windows 11.")
        elif err:
            print(f"[!] ipconfig returned an error: {err}")
        return entries

    current = {}
    for line in result.stdout.splitlines():
        m = RECORD_NAME_RE.match(line)
        if m:
            if current.get("hostname"):
                entries.append(current)
                if len(entries) >= limit:
                    return entries
            current = {"hostname": m.group(1).strip(), "record_type": "", "ttl": "", "data": ""}
            continue

        m = RECORD_TYPE_RE.match(line)
        if m and current:
            current["record_type"] = m.group(1).strip()
            continue

        m = TTL_RE.match(line)
        if m and current:
            current["ttl"] = m.group(1).strip()
            continue

        m = DATA_RE.match(line)
        if m and current:
            current["data"] = m.group(1).strip()
            continue

    if current.get("hostname"):
        entries.append(current)

    return entries[:limit]


def print_dns_cache(entries):
    print("DNS Cache")
    print("-" * 9)
    if not entries:
        print("  (no data found - not Windows, or cache empty)")
    for e in entries:
        print(f"  {e['hostname']:40} type: {e['record_type']:6} ttl: {e['ttl']:6} -> {e['data']}")
    print()


if __name__ == "__main__":
    data = get_dns_cache()
    print_dns_cache(data)
