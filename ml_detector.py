"""
ml_detector.py
Offline Machine Learning & Behavioral Anomaly Detection Engine for the
Digital Forensics Toolkit.

Provides explainable, deterministic ML + statistical scoring without requiring
external APIs or cloud connectivity:
  1. PowerShell / command-line Base64 (UTF-16LE / UTF-8) & hex deobfuscation.
  2. DNS / domain DGA & DNS-tunneling scoring (entropy, vowel/consonant ratio,
     bigram transition naturalness, label length, risky TLD).
  3. Process & command-line behavioral anomaly scoring (scikit-learn
     IsolationForest over extracted numeric features, with robust MAD fallback).
  4. Timeline burst & odd-hours concurrency detection (IsolationForest / Z-score
     over fixed time buckets).
  5. Data recovery / file carving triage prioritization.
  6. Automatic candidate IOC extraction for analyst one-click hunting.
"""

from __future__ import annotations

import base64
import ipaddress
import math
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest

    HAS_SKLEARN = True
except Exception:  # pragma: no cover - fallback for minimal environments
    np = None  # type: ignore
    IsolationForest = None  # type: ignore
    HAS_SKLEARN = False


RISKY_TLDS = (".top", ".xyz", ".tk", ".pw", ".cc", ".click", ".work", ".gq", ".ml", ".ru", ".zip")
COMMON_ENGLISH_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
    "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
    "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne",
    "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur", "ca", "el",
    "ta", "la", "ns", "ge", "lo", "us", "pe", "ec", "wa", "ac", "pr", "di", "wi",
    "fo", "go", "mi", "so", "no", "up", "ex", "tr", "sh", "ad", "ap", "cl", "sy",
    "mo", "da", "ho", "ou", "po", "pa", "do", "pl", "un", "cr", "sp", "br", "fr",
    "gr", "ch", "st", "ph", "qu", "gl", "sc", "dr", "bl", "fl", "sl", "sw", "tr",
    "my", "by", "we", "he", "me", "us", "am", "pm", "tv", "io", "ai", "ml", "db",
}
BENIGN_DOMAIN_ALLOWLIST = {
    "localhost", "local", "corp", "internal", "intranet", "arpa",
    "microsoft.com", "windowsupdate.com", "google.com", "googleapis.com",
    "gstatic.com", "github.com", "githubusercontent.com", "cloudflare.com",
    "akamaiedge.net", "akadns.net", "amazonaws.com", "azure.com", "apple.com",
}
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "wmic.exe", "msbuild.exe", "installutil.exe", "reg.exe", "vssadmin.exe",
}
SYSTEM_BINARIES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe",
}
SUSPICIOUS_PATH_FRAGMENTS = (
    "\\temp\\", "\\tmp\\", "\\users\\public\\", "\\downloads\\",
    "\\programdata\\", "\\appdata\\roaming\\", "\\windows\\tasks\\",
)
SENSITIVE_KEYWORDS_RE = re.compile(
    r"(confidential|password|passwd|salary|salaries|payroll|secret|\.kdbx|\.pfx|\.pem|"
    r"id_rsa|\bssn\b|customer|financ|merger|credential|vault|backup|export|staging)",
    re.I,
)
PAYLOAD_RISK_RULES = [
    (re.compile(r"(invoke-expression|\biex\b)", re.I), "Dynamic execution (IEX)", "high", "T1059.001"),
    (re.compile(r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|curl\s+|wget\s+)", re.I), "Remote download cradle", "high", "T1105"),
    (re.compile(r"(amsi|amsiinitfailed|amsiscanbuffer|set-mppreference.*disablerealtimemonitoring)", re.I), "Defense / AMSI / AV tampering", "critical", "T1562.001"),
    (re.compile(r"(sekurlsa|mimikatz|lsadump|minidumpwritedump|reg\s+save\s+hklm)", re.I), "Credential harvesting", "critical", "T1003"),
    (re.compile(r"(vssadmin.*delete\s+shadows|wmic.*shadowcopy\s+delete|wbadmin.*delete)", re.I), "Shadow copy deletion", "critical", "T1490"),
    (re.compile(r"(tcpclient|getstream\(\)|reverse|nc\s+-e|/dev/tcp)", re.I), "Network socket / reverse shell", "high", "T1071.001"),
    (re.compile(r"(frombase64string|gzipstream|memorystream)", re.I), "Multi-stage in-memory decoding", "medium", "T1027"),
]

_B64_CMD_RE = re.compile(
    r"(?:-(?:e|en|enc|enco|encodedcommand)\s+|frombase64string\s*\(\s*['\"]?)([A-Za-z0-9+/=]{12,})",
    re.I,
)
_STANDALONE_B64_RE = re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_printable_text(s: str) -> bool:
    if not s or len(s.strip()) < 3:
        return False
    printable = sum(1 for ch in s if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(s)) >= 0.82


def _try_decode_b64(token: str) -> tuple[str, str] | None:
    """Attempt UTF-16LE (PowerShell -enc default) then UTF-8 Base64 decoding."""
    padded = token.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if len(raw) < 4:
        return None

    # PowerShell -EncodedCommand uses UTF-16LE (lots of null high bytes for ASCII)
    if len(raw) % 2 == 0:
        try:
            u16 = raw.decode("utf-16-le").rstrip("\x00")
            if _is_printable_text(u16):
                return u16.strip(), "utf-16le"
        except Exception:
            pass

    try:
        u8 = raw.decode("utf-8").rstrip("\x00")
        if _is_printable_text(u8):
            return u8.strip(), "utf-8"
    except Exception:
        pass
    return None


def decode_encoded_commands(text: str) -> list[dict[str, Any]]:
    """
    Find and decode Base64-encoded payloads (e.g. PowerShell -enc or FromBase64String)
    and evaluate the decoded script against forensic risk patterns.
    """
    if not text:
        return []

    candidates: list[str] = []
    for m in _B64_CMD_RE.finditer(text):
        candidates.append(m.group(1))
    if not candidates:
        for m in _STANDALONE_B64_RE.finditer(text):
            tok = m.group(1)
            # Filter out ordinary long words or file paths without mixed case/digits
            if any(c.isdigit() for c in tok) or ("=" in tok) or (any(c.isupper() for c in tok) and any(c.islower() for c in tok)):
                candidates.append(tok)

    results: list[dict[str, Any]] = []
    seen_tokens = set()
    for tok in candidates:
        if tok in seen_tokens:
            continue
        seen_tokens.add(tok)
        decoded = _try_decode_b64(tok)
        if not decoded:
            continue
        decoded_text, encoding = decoded
        indicators = []
        max_sev = "info"
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        techniques = []
        for pattern, label, sev, tid in PAYLOAD_RISK_RULES:
            if pattern.search(decoded_text):
                indicators.append(label)
                techniques.append(tid)
                if sev_rank[sev] > sev_rank[max_sev]:
                    max_sev = sev

        urls = _URL_RE.findall(decoded_text)
        ips = [ip for ip in _IPV4_RE.findall(decoded_text) if _is_external_ip(ip)]
        if not indicators:
            # Benign or demo command (still useful for analyst transparency)
            max_sev = "low"
            indicators.append("Obfuscated/encoded execution (decoded cleanly)")

        results.append({
            "encoded_snippet": tok[:80] + ("..." if len(tok) > 80 else ""),
            "encoding": encoding,
            "decoded_text": decoded_text[:1000],
            "risk_severity": max_sev,
            "indicators": indicators,
            "techniques": sorted(set(techniques)) or ["T1059.001"],
            "extracted_urls": urls[:10],
            "extracted_ips": ips[:10],
        })
    return results


_RFC1918_OR_LOCAL = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _is_external_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip("[]"))
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
            return False
        if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _RFC1918_OR_LOCAL):
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.is_private:
            return False
        return True
    except ValueError:
        return False


def score_domain_dga(hostname: str) -> dict[str, Any]:
    """
    Score a domain name for DGA (Domain Generation Algorithm) or DNS-tunneling
    likelihood using interpretable lexical + n-gram features.
    """
    host = (hostname or "").lower().strip().rstrip(".")
    if not host or "." not in host:
        return {"hostname": host, "score": 0.0, "classification": "benign", "reasons": []}

    # Check known benign root suffixes
    for benign in BENIGN_DOMAIN_ALLOWLIST:
        if host == benign or host.endswith("." + benign):
            return {"hostname": host, "score": 0.02, "classification": "benign", "reasons": ["Allowlisted domain suffix"]}

    labels = [lbl for lbl in host.split(".") if lbl]
    # Inspect second-level / longest non-TLD label
    candidate_labels = labels[:-1] if len(labels) >= 2 else labels
    longest = max(candidate_labels, key=len) if candidate_labels else host

    alpha_chars = [c for c in longest if c.isalpha()]
    digit_chars = [c for c in longest if c.isdigit()]
    vowels = sum(1 for c in alpha_chars if c in "aeiou")
    vowel_ratio = vowels / max(1, len(alpha_chars))
    digit_ratio = len(digit_chars) / max(1, len(longest))
    ent = shannon_entropy(longest)

    # Longest consonant run
    max_cons_run = 0
    cur_run = 0
    for c in longest:
        if c.isalpha() and c not in "aeiou":
            cur_run += 1
            max_cons_run = max(max_cons_run, cur_run)
        else:
            cur_run = 0

    # Natural English/tech bigram hit ratio
    alpha_str = "".join(alpha_chars)
    bigrams = [alpha_str[i : i + 2] for i in range(max(0, len(alpha_str) - 1))]
    bigram_hit_ratio = (
        sum(1 for bg in bigrams if bg in COMMON_ENGLISH_BIGRAMS) / len(bigrams)
        if bigrams
        else 0.0
    )

    risky_tld = any(host.endswith(tld) for tld in RISKY_TLDS)

    # Calibrated logistic-style feature combination
    logit = -3.6
    reasons = []
    if len(longest) >= 12:
        logit += 0.9 + min(1.5, (len(longest) - 12) * 0.12)
        reasons.append(f"Long label ({len(longest)} chars)")
    if ent >= 3.2:
        logit += (ent - 3.0) * 1.9
        reasons.append(f"High character entropy ({ent:.2f})")
    if digit_ratio >= 0.18:
        logit += digit_ratio * 2.5
        reasons.append(f"Elevated digit mix ({digit_ratio:.0%})")
    if len(alpha_chars) >= 6 and vowel_ratio < 0.22:
        logit += 1.4
        reasons.append(f"Low vowel ratio ({vowel_ratio:.0%})")
    if max_cons_run >= 5:
        logit += 1.2
        reasons.append(f"Long consonant cluster ({max_cons_run})")
    if len(bigrams) >= 5 and bigram_hit_ratio < 0.22:
        logit += 1.3
        reasons.append(f"Unnatural character bigrams ({bigram_hit_ratio:.0%} common)")
    if risky_tld:
        logit += 1.1
        reasons.append("Low-reputation / high-abuse TLD")
    if len(host) > 60:
        logit += 1.6
        reasons.append(f"Excessive FQDN length ({len(host)} chars)")

    prob = round(1.0 / (1.0 + math.exp(-logit)), 3)
    if prob >= 0.72:
        cls = "likely_dga" if len(host) <= 60 else "likely_tunneling"
    elif prob >= 0.45:
        cls = "suspicious"
    else:
        cls = "benign"

    return {
        "hostname": host,
        "score": prob,
        "classification": cls,
        "entropy": round(ent, 2),
        "longest_label_len": len(longest),
        "bigram_naturalness": round(bigram_hit_ratio, 2),
        "reasons": reasons,
    }


def _parse_dt(value: str | None) -> datetime | None:
    if not value or value == "Unknown":
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def detect_timeline_anomalies(timeline_rows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """
    Group timeline events into 15-minute windows and apply IsolationForest
    (with robust MAD Z-score fallback) to spot unusual activity bursts,
    especially off-hours multi-category spikes.
    """
    if not timeline_rows or len(timeline_rows) < 4:
        return []

    buckets: dict[str, dict[str, Any]] = {}
    for row in timeline_rows:
        dt = row.get("time") or _parse_dt(row.get("time_str"))
        if not dt:
            continue
        minute_slot = (dt.minute // 15) * 15
        key = dt.replace(minute=minute_slot, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M")
        b = buckets.setdefault(
            key,
            {
                "window_start": key,
                "hour": dt.hour,
                "count": 0,
                "categories": set(),
                "sensitive_hits": 0,
                "events": [],
            },
        )
        b["count"] += 1
        cat = str(row.get("category", "")).split(" (")[0]
        b["categories"].add(cat)
        detail = str(row.get("detail", ""))
        if SENSITIVE_KEYWORDS_RE.search(detail) or "4625" in detail or "1102" in detail:
            b["sensitive_hits"] += 1
        b["events"].append(f"{row.get('time_str', key)} [{row.get('category')}] {detail[:90]}")

    if len(buckets) < 3:
        return []

    ordered = sorted(buckets.values(), key=lambda x: x["window_start"])
    features = []
    for b in ordered:
        is_odd_hour = 1.0 if 0 <= b["hour"] < 6 else 0.0
        features.append([
            float(b["count"]),
            float(len(b["categories"])),
            float(b["sensitive_hits"]),
            is_odd_hour,
        ])

    anomaly_scores: list[float] = []
    if HAS_SKLEARN and len(ordered) >= 5:
        X = np.array(features, dtype=float)
        model = IsolationForest(contamination=0.2, random_state=42, n_estimators=80)
        model.fit(X)
        raw_scores = -model.score_samples(X)  # higher = more anomalous
        # Normalize roughly to 0..1
        lo, hi = float(raw_scores.min()), float(raw_scores.max())
        span = max(1e-6, hi - lo)
        anomaly_scores = [round(float((s - lo) / span), 3) for s in raw_scores]
    else:
        # Robust median / MAD scoring
        counts = [f[0] for f in features]
        med = sorted(counts)[len(counts) // 2]
        devs = sorted(abs(c - med) for c in counts)
        mad = max(1.0, float(devs[len(devs) // 2]))
        for f in features:
            z = max(0.0, (f[0] - med) / (1.4826 * mad))
            bonus = 0.25 * f[2] + 0.2 * max(0.0, f[1] - 1.0) + 0.2 * f[3]
            anomaly_scores.append(round(min(1.0, (z + bonus) / 4.0), 3))

    bursts = []
    for b, sc in zip(ordered, anomaly_scores):
        # Require substantive multi-signal evidence to avoid noisy alerts on clean systems
        multi_cat = len(b["categories"]) >= 2
        odd_hour = 0 <= b["hour"] < 6
        if (sc >= 0.68 and (b["count"] >= 3 or b["sensitive_hits"] >= 1)) and (multi_cat or odd_hour or b["count"] >= 5):
            bursts.append({
                "window_start": b["window_start"],
                "anomaly_score": sc,
                "event_count": b["count"],
                "distinct_categories": sorted(b["categories"]),
                "sensitive_hits": b["sensitive_hits"],
                "odd_hours": odd_hour,
                "sample_events": b["events"][:6],
            })

    bursts.sort(key=lambda x: x["anomaly_score"], reverse=True)
    return bursts[:5]


def analyze_command_ml(
    processes: list[dict[str, Any]] | None,
    powershell_history: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Score processes & PowerShell history commands for behavioral anomalies and
    automatically decode obfuscated Base64 payloads.
    Returns (decoded_payloads, command_anomalies).
    """
    decoded_payloads: list[dict[str, Any]] = []
    command_anomalies: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []

    for p in (processes if isinstance(processes, list) else []):
        cmd = str(p.get("cmdline") or p.get("exe") or "")
        name = str(p.get("name") or "")
        exe = str(p.get("exe") or "")
        if not cmd and not name:
            continue
        records.append({
            "source": "running-processes",
            "label": f"PID {p.get('pid')} {name}",
            "command": cmd,
            "name": name.lower(),
            "exe": exe.lower(),
            "time": p.get("started"),
        })

    if isinstance(powershell_history, dict):
        for entry in powershell_history.get("entries", []):
            cmd = str(entry.get("command") or "")
            if not cmd:
                continue
            records.append({
                "source": "powershell-history",
                "label": f"PS [{entry.get('user', 'unknown')}] line {entry.get('line_number', '?')}",
                "command": cmd,
                "name": "powershell.exe",
                "exe": "",
                "time": entry.get("last_modified"),
            })

    if not records:
        return [], []

    feature_rows = []
    for rec in records:
        cmd = rec["command"]
        ent = shannon_entropy(cmd)
        length = len(cmd)
        has_b64_flag = 1.0 if _B64_CMD_RE.search(cmd) else 0.0
        has_lolbin = 1.0 if (rec["name"] in LOLBINS or any(lb in cmd.lower() for lb in LOLBINS)) else 0.0
        susp_path = 1.0 if any(frag in (rec["exe"] + " " + cmd.lower()) for frag in SUSPICIOUS_PATH_FRAGMENTS) else 0.0
        sys_masq = 1.0 if (rec["name"] in SYSTEM_BINARIES and rec["exe"] and rec["exe"] != "unknown" and "\\windows\\" not in rec["exe"]) else 0.0
        special_ratio = sum(1 for c in cmd if not c.isalnum() and c not in " .\\/-_:") / max(1, length)

        feature_rows.append([
            min(length, 500) / 500.0,
            ent / 6.0,
            has_b64_flag,
            has_lolbin,
            susp_path,
            sys_masq,
            special_ratio,
        ])

        for dec in decode_encoded_commands(cmd):
            decoded_payloads.append({
                "source": rec["source"],
                "context": rec["label"],
                "time": rec["time"],
                **dec,
            })

    if HAS_SKLEARN and len(feature_rows) >= 6:
        X = np.array(feature_rows, dtype=float)
        clf = IsolationForest(contamination=0.2, random_state=42, n_estimators=60)
        clf.fit(X)
        iso_scores = -clf.score_samples(X)
        lo, hi = float(iso_scores.min()), float(iso_scores.max())
        span = max(1e-6, hi - lo)
        norm_iso = [float((s - lo) / span) for s in iso_scores]
    else:
        norm_iso = [0.0] * len(feature_rows)

    for rec, feat, iso in zip(records, feature_rows, norm_iso):
        # Combine unsupervised IsolationForest outlier score with domain feature weights
        domain_score = (
            0.35 * feat[2]  # encoded flag
            + 0.25 * feat[4]  # suspicious path
            + 0.35 * feat[5]  # system binary masquerading
            + 0.15 * feat[3]  # lolbin
            + (0.20 if feat[1] > 0.72 and len(rec["command"]) > 40 else 0.0)
        )
        combined = round(min(1.0, 0.45 * iso + 0.75 * domain_score), 3)
        if combined >= 0.55 and domain_score >= 0.25:
            reasons = []
            if feat[2] > 0:
                reasons.append("Encoded/obfuscated arguments")
            if feat[5] > 0:
                reasons.append("Core Windows binary name outside System32/Windows")
            if feat[4] > 0:
                reasons.append("User-writable execution path")
            if feat[1] > 0.72 and len(rec["command"]) > 40:
                reasons.append(f"High command entropy ({feat[1] * 6.0:.2f})")
            if HAS_SKLEARN and len(feature_rows) >= 6 and iso >= 0.6:
                reasons.append(f"IsolationForest outlier (score {iso:.2f})")
            command_anomalies.append({
                "source": rec["source"],
                "label": rec["label"],
                "command": rec["command"][:240],
                "score": combined,
                "reasons": reasons,
                "time": rec["time"],
            })

    return decoded_payloads, command_anomalies


def analyze_recovered_files(
    file_recovery: dict[str, Any] | None,
    threat_scan: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Prioritize recovered/carved files by sensitivity, executable type, and threat hits."""
    if not isinstance(file_recovery, dict):
        return []
    items: list[dict[str, Any]] = []

    threat_sources = set()
    if isinstance(threat_scan, dict):
        for f in threat_scan.get("findings", []):
            threat_sources.add(str(f.get("source", "")).lower())

    for rb in file_recovery.get("recycle_bin_recovered", []):
        path = str(rb.get("original_path") or "")
        score = 0.25
        reasons = []
        if SENSITIVE_KEYWORDS_RE.search(path):
            score += 0.50
            reasons.append("Filename matches sensitive/confidential keywords")
        if rb.get("recoverable"):
            score += 0.15
            reasons.append("Payload intact and recoverable ($R data file present)")
        if path.lower() in threat_sources:
            score += 0.30
            reasons.append("Matched threat/YARA signature")
        if score >= 0.50:
            items.append({
                "item": path,
                "kind": "recycle_bin_recovered",
                "priority_score": round(min(1.0, score), 2),
                "reasons": reasons,
                "size_bytes": rb.get("original_size_bytes"),
                "time": rb.get("deleted_timestamp"),
            })

    for carved in file_recovery.get("carved_files", []):
        name = str(carved.get("name") or "")
        ftype = str(carved.get("type") or "")
        score = 0.20
        reasons = []
        if ftype == "PE Executable":
            score += 0.55
            reasons.append("Carved unallocated Windows PE executable")
        elif ftype in ("PDF", "ZIP/Office", "SQLite"):
            score += 0.35
            reasons.append(f"Carved document/archive ({ftype})")
        if name.lower() in threat_sources:
            score += 0.35
            reasons.append("Matched threat/YARA signature")
        if score >= 0.50:
            items.append({
                "item": name,
                "kind": "carved_file",
                "priority_score": round(min(1.0, score), 2),
                "reasons": reasons,
                "size_bytes": carved.get("size_bytes"),
                "sha256": carved.get("sha256"),
            })

    items.sort(key=lambda x: x["priority_score"], reverse=True)
    return items[:12]


def extract_candidate_iocs(
    evidence: dict[str, Any],
    domain_scores: list[dict[str, Any]],
    decoded_payloads: list[dict[str, Any]],
    existing_iocs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Automatically extract candidate IOCs (IPs, suspicious domains, carved PE hashes,
    suspicious executables) that are not already tracked in the case.
    """
    existing = {str(i.get("value", "")).strip().lower() for i in (existing_iocs or [])}
    candidates: list[dict[str, Any]] = []
    seen = set(existing)

    def _add(kind: str, value: str, confidence: float, rationale: str):
        v = (value or "").strip()
        if not v or v.lower() in seen:
            return
        seen.add(v.lower())
        candidates.append({
            "kind": kind,
            "value": v,
            "confidence": round(confidence, 2),
            "rationale": rationale,
        })

    # 1. External IPs on suspicious ports or from LOLBins/masqueraded processes
    bad_ports = {4444, 1337, 31337, 5555, 6667, 8888, 9999, 1234, 9001, 9050}
    for c in (evidence.get("network-connections") or []):
        remote = str(c.get("remote_addr") or "")
        if ":" not in remote:
            continue
        ip, _, port_s = remote.rpartition(":")
        if not _is_external_ip(ip):
            continue
        try:
            port = int(port_s)
        except ValueError:
            port = 0
        pname = str(c.get("process_name") or "").lower()
        if port in bad_ports or pname in LOLBINS or pname == "rclone.exe":
            _add("ip", ip.strip("[]"), 0.88 if port in bad_ports else 0.74,
                 f"External connection from {c.get('process_name')} to {remote}")

    # 2. High-scoring DGA / tunneling domains
    for ds in domain_scores:
        if ds["score"] >= 0.65:
            _add("domain", ds["hostname"], ds["score"],
                 f"ML domain scorer ({ds['classification']}): {', '.join(ds['reasons'][:2])}")

    # 3. Decoded payload URLs & IPs
    for dec in decoded_payloads:
        for ip in dec.get("extracted_ips", []):
            _add("ip", ip, 0.85, f"Extracted from decoded command ({dec['context']})")
        for url in dec.get("extracted_urls", []):
            host_m = re.match(r"https?://([^/:]+)", url, re.I)
            if host_m:
                _add("domain", host_m.group(1), 0.82, f"URL domain inside decoded command ({dec['context']})")

    # 4. Carved PE hashes & masqueraded executables
    carver = evidence.get("file-carver")
    if isinstance(carver, dict):
        for c in carver.get("carved_files", []):
            if c.get("type") == "PE Executable" and c.get("sha256"):
                _add("hash", c["sha256"], 0.78, f"Carved unallocated PE executable ({c.get('name')})")

    for p in (evidence.get("running-processes") or []):
        exe = str(p.get("exe") or "")
        name = str(p.get("name") or "").lower()
        if name in SYSTEM_BINARIES and exe and exe != "Unknown" and "\\windows\\" not in exe.lower():
            _add("filename", exe, 0.90, f"Masqueraded system binary path ({name})")

    candidates.sort(key=lambda x: x["confidence"], reverse=True)
    return candidates[:15]


def run_ml_analysis(
    evidence: dict[str, Any] | None,
    timeline_rows: list[dict[str, Any]] | None = None,
    existing_iocs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Run the complete offline ML & forensic behavioral analysis pipeline.
    Returns structured anomalies (compatible with intel.py detections) plus
    decoded payloads, domain scores, timeline bursts, recovery triage, and
    candidate IOCs.
    """
    evidence = evidence or {}
    anomalies: list[dict[str, Any]] = []

    # 1. Domain DGA / tunneling ML scoring
    domain_scores: list[dict[str, Any]] = []
    seen_hosts = set()
    for r in (evidence.get("dns-cache") or []):
        host = (r.get("hostname") or "").lower().rstrip(".")
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        sc = score_domain_dga(host)
        domain_scores.append(sc)
        if sc["score"] >= 0.65:
            anomalies.append({
                "title": f"ML Anomaly: Suspicious domain pattern ({host})",
                "severity": "high" if sc["score"] >= 0.8 else "medium",
                "tactic": "Command and Control",
                "technique_id": "T1568.002" if sc["classification"] != "likely_tunneling" else "T1071.004",
                "technique_name": "Dynamic Resolution: Domain Generation Algorithms",
                "description": (
                    f"Lexical & n-gram ML scorer rated '{host}' at {sc['score']:.2f} "
                    f"({sc['classification']}): {', '.join(sc['reasons'])}."
                ),
                "recommendation": "Block/sinkhole the domain if unauthorized and identify the resolving process.",
                "evidence": [{"artifact": "dns-cache", "summary": f"{host} (ML score={sc['score']:.2f}, entropy={sc['entropy']})"}],
                "time": None,
                "source": "ml",
                "confidence": sc["score"],
                "model": "Lexical-Bigram DGA Classifier",
            })
    domain_scores.sort(key=lambda x: x["score"], reverse=True)

    # 2. Command & Process IsolationForest + Base64 Deobfuscation
    decoded_payloads, cmd_anomalies = analyze_command_ml(
        evidence.get("running-processes"),
        evidence.get("powershell-history"),
    )
    for ca in cmd_anomalies:
        anomalies.append({
            "title": f"ML Behavioral Outlier: {ca['label']}",
            "severity": "high" if ca["score"] >= 0.78 else "medium",
            "tactic": "Execution",
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "description": (
                f"Process/command anomaly score {ca['score']:.2f}: {'; '.join(ca['reasons'])}."
            ),
            "recommendation": "Inspect the full command line, parent process, and any decoded payload.",
            "evidence": [{"artifact": ca["source"], "summary": f"{ca['label']} -> {ca['command']}"}],
            "time": ca.get("time"),
            "source": "ml",
            "confidence": ca["score"],
            "model": "IsolationForest Command Profiler" if HAS_SKLEARN else "Statistical Command Profiler",
        })

    # 3. Timeline Burst & Off-Hours Anomaly Detection
    timeline_bursts = detect_timeline_anomalies(timeline_rows)
    for burst in timeline_bursts:
        anomalies.append({
            "title": f"ML Timeline Burst: {burst['event_count']} events in 15m ({burst['window_start']})",
            "severity": "high" if (burst["odd_hours"] and burst["sensitive_hits"] > 0) else "medium",
            "tactic": "Collection",
            "technique_id": "T1005",
            "technique_name": "Data from Local System",
            "description": (
                f"Activity spike across {len(burst['distinct_categories'])} artifact categories "
                f"({', '.join(burst['distinct_categories'])}) with anomaly score {burst['anomaly_score']:.2f}"
                + (" during odd hours (00:00-06:00)." if burst["odd_hours"] else ".")
            ),
            "recommendation": "Pivot to this 15-minute window in the Timeline tab to inspect the exact sequence.",
            "evidence": [{"artifact": "timeline", "summary": ev} for ev in burst["sample_events"]],
            "time": burst["window_start"] + ":00",
            "source": "ml",
            "confidence": burst["anomaly_score"],
            "model": "IsolationForest Temporal Burst" if HAS_SKLEARN else "MAD Z-Score Temporal Burst",
        })

    # 4. Data Recovery / File Carver Triage
    recovery_triage = analyze_recovered_files(
        evidence.get("file-carver"),
        evidence.get("threat-scanner"),
    )

    # 5. Candidate IOCs
    suggested_iocs = extract_candidate_iocs(
        evidence, domain_scores, decoded_payloads, existing_iocs=existing_iocs
    )

    return {
        "engine": "scikit-learn IsolationForest + Forensic ML" if HAS_SKLEARN else "Statistical Forensic ML",
        "sklearn_enabled": HAS_SKLEARN,
        "anomalies": anomalies,
        "decoded_payloads": decoded_payloads,
        "domain_scores": domain_scores[:15],
        "timeline_bursts": timeline_bursts,
        "recovery_triage": recovery_triage,
        "suggested_iocs": suggested_iocs,
    }
