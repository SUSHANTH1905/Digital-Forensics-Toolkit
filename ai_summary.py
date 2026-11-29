"""
ai_summary.py
Multi-Provider AI & Offline Forensic Intelligence Engine for the
Digital Forensics Toolkit.

Capabilities:
  1. Multi-provider LLM support (zero extra dependencies required; uses stdlib
     urllib.request, or installed SDKs):
       - Google Gemini (GEMINI_API_KEY / GOOGLE_API_KEY)
       - OpenAI / OpenAI-compatible (OPENAI_API_KEY + optional OPENAI_BASE_URL)
       - Anthropic Claude (ANTHROPIC_API_KEY)
       - Local Ollama (OLLAMA_HOST / OLLAMA_MODEL)
     Plus runtime configuration via configure_ai() / get_ai_status().
  2. Rich Offline Forensic AI Engine (always available, 100% offline):
       - Integrates ml_detector.py (IsolationForest timeline bursts, DGA domain
         scoring, PowerShell Base64 UTF-16LE/UTF-8 payload decoding, recovery
         triage, and candidate IOC extraction).
       - Reconstructs a chronological kill-chain narrative and generates
         artifact-specific prioritized containment/verification actions.
  3. Interactive Investigation Copilot (answer_investigation_question):
       - Answers analyst natural-language questions grounded strictly in the
         collected findings, timeline, detections, ML anomalies, and custody log.
  4. Command / Payload Analyzer (analyze_command_snippet):
       - Deobfuscates encoded scripts and explains risk + MITRE ATT&CK mapping.

IMPORTANT: Automated AI and ML outputs assist triage and human review; they
never establish a legal verdict or replace independent verification of evidence.
"""

from __future__ import annotations

import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ml_detector import (
    LOLBINS,
    decode_encoded_commands,
    run_ml_analysis,
)

DISCLAIMER = (
    "This summary is generated to assist triage, not to establish fact. It does not "
    "constitute a legal conclusion, an accusation, or proof of wrongdoing. All findings "
    "should be independently verified by reviewing the underlying evidence before being "
    "relied upon for any decision."
)

DEFAULT_MODELS = {
    "gemini": "gemini-2.5-flash",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-6",
    "ollama": "llama3.1",
}

_CONFIG_LOCK = threading.Lock()
_RUNTIME_CONFIG: dict[str, Any] = {
    "provider": os.environ.get("DFT_AI_PROVIDER", "auto").lower(),
    "model": os.environ.get("DFT_AI_MODEL", ""),
    "api_key": "",
    "base_url": os.environ.get("OPENAI_BASE_URL", os.environ.get("OLLAMA_HOST", "")),
    "redact": os.environ.get("DFT_AI_REDACT", "false").lower() in ("1", "true", "yes"),
}


# ------------------------------------------------------------------ config

def configure_ai(
    provider: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    redact: bool | None = None,
) -> dict[str, Any]:
    """Update runtime AI provider settings (in-memory, never written to disk)."""
    valid_providers = {"auto", "gemini", "openai", "anthropic", "ollama", "offline"}
    with _CONFIG_LOCK:
        if provider is not None:
            p = provider.strip().lower()
            if p not in valid_providers:
                raise ValueError(f"Unsupported provider '{provider}'. Must be one of {sorted(valid_providers)}")
            _RUNTIME_CONFIG["provider"] = p
        if model is not None:
            _RUNTIME_CONFIG["model"] = model.strip()
        if api_key is not None:
            _RUNTIME_CONFIG["api_key"] = api_key.strip()
        if base_url is not None:
            _RUNTIME_CONFIG["base_url"] = base_url.strip()
        if redact is not None:
            _RUNTIME_CONFIG["redact"] = bool(redact)
    return get_ai_status()


def _resolve_provider_chain() -> list[tuple[str, str, str, str]]:
    """
    Returns ordered list of (provider, api_key, model, base_url) candidates
    ready to attempt. Empty list means offline engine only.
    """
    with _CONFIG_LOCK:
        cfg = dict(_RUNTIME_CONFIG)

    pref = cfg["provider"]
    if pref == "offline":
        return []

    gemini_key = cfg["api_key"] if pref == "gemini" and cfg["api_key"] else (
        os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or ""
    )
    openai_key = cfg["api_key"] if pref == "openai" and cfg["api_key"] else (
        os.environ.get("OPENAI_API_KEY") or ""
    )
    anthropic_key = cfg["api_key"] if pref == "anthropic" and cfg["api_key"] else (
        os.environ.get("ANTHROPIC_API_KEY") or ""
    )
    ollama_host = (
        (cfg["base_url"] if pref == "ollama" and cfg["base_url"] else "")
        or os.environ.get("OLLAMA_HOST")
        or ("http://localhost:11434" if pref == "ollama" else "")
    )

    candidates: list[tuple[str, str, str, str]] = []

    def _model_for(p: str) -> str:
        if cfg["model"] and (pref == p or pref == "auto"):
            return cfg["model"]
        env_model = os.environ.get("OLLAMA_MODEL") if p == "ollama" else None
        return env_model or DEFAULT_MODELS[p]

    if pref == "auto":
        if gemini_key:
            candidates.append(("gemini", gemini_key, _model_for("gemini"), ""))
        if openai_key:
            candidates.append(("openai", openai_key, _model_for("openai"), cfg["base_url"] or "https://api.openai.com/v1"))
        if anthropic_key:
            candidates.append(("anthropic", anthropic_key, _model_for("anthropic"), ""))
        if ollama_host:
            candidates.append(("ollama", "", _model_for("ollama"), ollama_host))
    elif pref == "gemini" and gemini_key:
        candidates.append(("gemini", gemini_key, _model_for("gemini"), ""))
    elif pref == "openai" and openai_key:
        candidates.append(("openai", openai_key, _model_for("openai"), cfg["base_url"] or "https://api.openai.com/v1"))
    elif pref == "anthropic" and anthropic_key:
        candidates.append(("anthropic", anthropic_key, _model_for("anthropic"), ""))
    elif pref == "ollama" and ollama_host:
        candidates.append(("ollama", "", _model_for("ollama"), ollama_host))

    return candidates


def get_ai_status() -> dict[str, Any]:
    """Report active AI provider capabilities without leaking secret keys."""
    with _CONFIG_LOCK:
        cfg = dict(_RUNTIME_CONFIG)
    chain = _resolve_provider_chain()
    active = chain[0] if chain else None
    return {
        "mode": active[0] if active else "offline",
        "configured_provider": cfg["provider"],
        "active_model": active[2] if active else "Forensic-ML + KillChain-Synthesizer",
        "llm_available": bool(chain),
        "redact": cfg["redact"],
        "providers_detected": {
            "gemini": bool((cfg["provider"] == "gemini" and cfg["api_key"]) or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")),
            "openai": bool((cfg["provider"] == "openai" and cfg["api_key"]) or os.environ.get("OPENAI_API_KEY")),
            "anthropic": bool((cfg["provider"] == "anthropic" and cfg["api_key"]) or os.environ.get("ANTHROPIC_API_KEY")),
            "ollama": bool((cfg["provider"] == "ollama" and (cfg["base_url"] or True)) or os.environ.get("OLLAMA_HOST")),
        },
        "offline_ml_available": True,
    }


# ------------------------------------------------------------------ HTTP LLM clients

def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int = 25) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _call_gemini(prompt: str, api_key: str, model: str, system_prompt: str = "", max_tokens: int = 900) -> str | None:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model)}:generateContent?key={urllib.parse.quote(api_key)}"
    body: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": max_tokens},
    }
    if system_prompt:
        body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
    res = _http_post_json(url, body, {})
    candidates = res.get("candidates") or []
    if not candidates:
        return None
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
    return text or None


def _call_openai(prompt: str, api_key: str, model: str, base_url: str, system_prompt: str = "", max_tokens: int = 900) -> str | None:
    base = (base_url or "https://api.openai.com/v1").rstrip("/")
    url = f"{base}/chat/completions"
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})
    res = _http_post_json(
        url,
        {"model": model, "messages": messages, "temperature": 0.2, "max_tokens": max_tokens},
        {"Authorization": f"Bearer {api_key}"},
    )
    choices = res.get("choices") or []
    if not choices:
        return None
    return (choices[0].get("message", {}).get("content") or "").strip() or None


def _call_anthropic(prompt: str, api_key: str, model: str, system_prompt: str = "", max_tokens: int = 900) -> str | None:
    try:
        import anthropic  # optional SDK fast path
        client = anthropic.Anthropic(api_key=api_key)
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system_prompt:
            kwargs["system"] = system_prompt
        response = client.messages.create(**kwargs)
        blocks = [b.text for b in response.content if getattr(b, "type", None) == "text"]
        text = "\n".join(blocks).strip()
        if text:
            return text
    except ImportError:
        pass

    payload: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [{"role": "user", "content": prompt}],
    }
    if system_prompt:
        payload["system"] = system_prompt
    res = _http_post_json(
        "https://api.anthropic.com/v1/messages",
        payload,
        {"x-api-key": api_key, "anthropic-version": "2023-06-01"},
    )
    blocks = [b.get("text", "") for b in res.get("content", []) if b.get("type") == "text"]
    return "\n".join(blocks).strip() or None


def _call_ollama(prompt: str, model: str, base_url: str, system_prompt: str = "", max_tokens: int = 900) -> str | None:
    base = (base_url or "http://localhost:11434").rstrip("/")
    url = f"{base}/api/chat"
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})
    res = _http_post_json(
        url,
        {"model": model, "messages": messages, "stream": False, "options": {"num_predict": max_tokens, "temperature": 0.2}},
        {},
        timeout=30,
    )
    return (res.get("message", {}).get("content") or "").strip() or None


def _invoke_llm(prompt: str, system_prompt: str = "", max_tokens: int = 900) -> tuple[str | None, str | None, str | None]:
    """
    Try each configured LLM provider in priority order.
    Returns (text, provider_name, model_name) or (None, None, None).
    """
    for provider, api_key, model, base_url in _resolve_provider_chain():
        try:
            text = None
            if provider == "gemini":
                text = _call_gemini(prompt, api_key, model, system_prompt, max_tokens)
            elif provider == "openai":
                text = _call_openai(prompt, api_key, model, base_url, system_prompt, max_tokens)
            elif provider == "anthropic":
                text = _call_anthropic(prompt, api_key, model, system_prompt, max_tokens)
            elif provider == "ollama":
                text = _call_ollama(prompt, model, base_url, system_prompt, max_tokens)
            if text:
                return text, provider, model
        except Exception:
            continue
    return None, None, None


def _redact_text(text: str, system_info: dict[str, Any] | None = None) -> str:
    """Optionally mask hostnames, usernames, and private RFC1918 IPs before cloud LLM calls."""
    out = text
    sys_info = system_info or {}
    for key, token in (("Computer Name", "[HOST]"), ("Current User", "[USER]")):
        val = str(sys_info.get(key) or "").strip()
        if val and val != "Unknown" and len(val) >= 2:
            out = re.sub(re.escape(val), token, out, flags=re.I)
    out = re.sub(r"C:\\Users\\[^\\\s\"']+", r"C:\\Users\\[USER]", out, flags=re.I)
    out = re.sub(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "[INTERNAL_IP]", out)
    return out


# ------------------------------------------------------------------ rule risk & bundle

def _risk_level_rule_based(suspicious_flag_count: int, correlation_count: int) -> tuple[str, str]:
    """
    Simple, transparent thresholding - preserved for backward compatibility
    and when detailed detection scoring isn't passed.
    """
    total_signals = suspicious_flag_count + (correlation_count * 2)

    if total_signals == 0:
        return "Low", "No suspicious-activity flags or cross-artifact correlations were found."
    elif total_signals <= 3:
        return (
            "Low-Medium",
            f"{suspicious_flag_count} suspicious-activity flag(s) and {correlation_count} "
            "correlation(s) found. Isolated signals - worth a quick review but not necessarily "
            "indicative of a broader issue.",
        )
    elif total_signals <= 7:
        return (
            "Medium",
            f"{suspicious_flag_count} suspicious-activity flag(s) and {correlation_count} "
            "correlation(s) found. Enough signals together that a closer manual review is "
            "warranted.",
        )
    else:
        return (
            "Medium-High",
            f"{suspicious_flag_count} suspicious-activity flag(s) and {correlation_count} "
            "correlation(s) found. A notable concentration of signals - prioritize manual "
            "review of the underlying evidence.",
        )


def build_summary_bundle(
    suspicious_flags=None,
    correlation_findings=None,
    system_info=None,
    *,
    detections=None,
    ml_results=None,
    evidence=None,
    timeline_rows=None,
    custody_status=None,
):
    """
    Reduces the investigation's findings down to a compact, structured bundle -
    this is the only data sent to an external AI API, deliberately excluding
    bulk raw browser history or full event logs.
    """
    suspicious_flags = list(suspicious_flags or [])
    correlation_findings = list(correlation_findings or [])
    detections = list(detections or [])
    system_info = system_info or {}

    if ml_results is None and evidence is not None:
        ml_results = run_ml_analysis(evidence, timeline_rows=timeline_rows)
    ml_results = ml_results or {}

    compact_dets = [
        {
            "id": d.get("id", ""),
            "severity": d.get("severity", "medium"),
            "tactic": d.get("tactic", ""),
            "technique_id": d.get("technique_id", ""),
            "title": d.get("title", ""),
            "time": d.get("time"),
            "source": d.get("source", "rule"),
            "evidence_preview": [e.get("summary", "")[:140] for e in (d.get("evidence") or [])[:3]],
        }
        for d in detections[:30]
    ]

    return {
        "hostname": system_info.get("Computer Name", "Unknown"),
        "os": system_info.get("Windows Version", "Unknown"),
        "current_user": system_info.get("Current User", "Unknown"),
        "report_time": system_info.get("Report Generated", "Unknown"),
        "suspicious_flags": suspicious_flags,
        "correlations": [
            {
                "pattern": f.get("pattern", ""),
                "description": f.get("description", ""),
                "events": [
                    f"{e.get('time_str', '')} ({e.get('category', '')}) {str(e.get('detail', ''))[:100]}"
                    for e in (f.get("events") or [])[:5]
                ],
            }
            for f in correlation_findings
        ],
        "detections": compact_dets,
        "ml_anomalies": ml_results.get("anomalies", [])[:12],
        "decoded_payloads": ml_results.get("decoded_payloads", [])[:10],
        "timeline_bursts": ml_results.get("timeline_bursts", [])[:5],
        "domain_scores": [d for d in ml_results.get("domain_scores", []) if d.get("score", 0) >= 0.45][:8],
        "recovery_triage": ml_results.get("recovery_triage", [])[:8],
        "suggested_iocs": ml_results.get("suggested_iocs", [])[:10],
        "ml_engine": ml_results.get("engine", "offline-forensic"),
        "custody_status": custody_status,
    }


# ------------------------------------------------------------------ offline intelligence synthesis

_PHASE_ORDER = [
    ("Initial Access & Auth", {"Initial Access", "Credential Access"}),
    ("Execution & Defense Evasion", {"Execution", "Defense Evasion", "Privilege Escalation"}),
    ("Persistence & Discovery", {"Persistence", "Discovery", "Lateral Movement"}),
    ("Collection & Exfiltration", {"Collection", "Exfiltration", "Command and Control", "Impact"}),
]


def _synthesize_kill_chain(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    phases = []
    dets = bundle.get("detections", [])
    for phase_name, tactics in _PHASE_ORDER:
        matched = [d for d in dets if d.get("tactic") in tactics]
        if matched:
            matched_sorted = sorted(matched, key=lambda d: d.get("time") or "9999")
            times = [d["time"] for d in matched_sorted if d.get("time")]
            phases.append({
                "phase": phase_name,
                "count": len(matched),
                "time_span": f"{times[0]} -> {times[-1]}" if len(times) > 1 else (times[0] if times else "Timestamp unrecorded"),
                "highlights": [f"{d['title']} ({d['technique_id']})" for d in matched_sorted[:4]],
            })
    return phases


def _build_specific_actions(bundle: dict[str, Any]) -> list[str]:
    actions: list[str] = []
    dets = bundle.get("detections", [])
    titles_lower = " ".join(
        [d.get("title", "").lower() for d in dets]
        + [f.lower() for f in bundle.get("suspicious_flags", [])]
    )

    if any("1102" in str(d) or "audit log cleared" in d.get("title", "").lower() for d in dets):
        actions.append(
            "Preserve external/SIEM logs and Volume Shadow Copies immediately: Security Event ID 1102 (audit log cleared) indicates potential anti-forensic tampering."
        )
    for dec in bundle.get("decoded_payloads", [])[:2]:
        actions.append(
            f"Inspect decoded Base64 command in {dec['context']}: \"{dec['decoded_text'][:110]}\" and verify parent process lineage."
        )
    if any("masquerad" in d.get("title", "").lower() or d.get("technique_id") == "T1036.005" for d in dets):
        actions.append(
            "Hash and isolate any core Windows binary running outside C:\\Windows\\System32 (masquerading indicator T1036.005) and inspect its active sockets."
        )
    if any(d.get("technique_id") in ("T1052.001", "T1567.002", "T1048") for d in dets) or "usb" in titles_lower:
        actions.append(
            "Audit removable USB serials and cloud-transfer destinations (Drive/MEGA/WeTransfer/rclone) against DLP records and confirm authorization with the custodian."
        )
    if any(d.get("technique_id", "").startswith("T1110") or "failed login" in titles_lower for d in dets):
        actions.append(
            "Review source IPs/workstations for the 4625 failed logon burst followed by 4624 success; enforce password reset / MFA review for the affected account."
        )
    if any(d.get("tactic") == "Persistence" for d in dets):
        actions.append(
            "Audit newly created local accounts, Run keys, services (7045), and non-Microsoft scheduled tasks running as SYSTEM before reconnecting the host."
        )
    if bundle.get("recovery_triage"):
        top_rec = bundle["recovery_triage"][0]
        actions.append(
            f"Prioritize recovering & hashing deleted/carved artifact '{top_rec['item']}' (triage score {top_rec['priority_score']:.2f})."
        )
    if bundle.get("suggested_iocs"):
        top_ioc = bundle["suggested_iocs"][0]
        actions.append(
            f"Promote extracted {top_ioc['kind']} IOC '{top_ioc['value']}' to Case IOCs and sweep peer endpoints."
        )
    if not actions:
        actions = [
            "No high-risk signals detected; archive this snapshot as a clean baseline.",
            "Continue periodic collection and custody verification.",
        ]
    return actions[:6]


def _assess_overall_risk(bundle: dict[str, Any]) -> tuple[str, str]:
    dets = bundle.get("detections", [])
    flags = bundle.get("suspicious_flags", [])
    corrs = bundle.get("correlations", [])
    if dets:
        crit = sum(1 for d in dets if d.get("severity") == "critical")
        high = sum(1 for d in dets if d.get("severity") == "high")
        med = sum(1 for d in dets if d.get("severity") == "medium")
        if crit >= 1 or high >= 3:
            return (
                "High-Critical",
                f"{crit} critical, {high} high, and {med} medium detections across "
                f"{len(corrs)} cross-artifact correlation(s) and {len(bundle.get('ml_anomalies', []))} ML anomaly signal(s).",
            )
        if high >= 1 or med >= 2:
            return (
                "Medium-High",
                f"{high} high and {med} medium detections with {len(corrs)} correlation(s) warrant prompt manual triage.",
            )
    return _risk_level_rule_based(len(flags), len(corrs))


def _offline_ai_summary(bundle: dict[str, Any]) -> dict[str, Any]:
    flags = bundle["suspicious_flags"]
    correlations = bundle["correlations"]
    dets = bundle.get("detections", [])
    decoded = bundle.get("decoded_payloads", [])
    bursts = bundle.get("timeline_bursts", [])
    ml_anomalies = bundle.get("ml_anomalies", [])
    suggested_iocs = bundle.get("suggested_iocs", [])

    risk_level, risk_rationale = _assess_overall_risk(bundle)
    phases = _synthesize_kill_chain(bundle)
    actions = _build_specific_actions(bundle)

    lines: list[str] = []
    lines.append(f"AI Forensic Triage Brief — {bundle['hostname']} ({bundle['report_time']})")
    lines.append(f"Engine: Offline {bundle.get('ml_engine', 'Forensic AI')} | Risk: {risk_level}")
    lines.append(f"Rationale: {risk_rationale}")
    lines.append("")

    # Executive narrative
    if phases:
        lines.append("Reconstructed Investigation Narrative:")
        for p in phases:
            lines.append(f"  • {p['phase']} [{p['time_span']}]: {', '.join(p['highlights'])}")
        lines.append("")
    elif flags or correlations:
        lines.append("Observed Signals:")
        for f in flags[:8]:
            lines.append(f"  • {f}")
        for c in correlations[:5]:
            lines.append(f"  • {c['pattern']}: {c['description']}")
        lines.append("")
    else:
        lines.append("Executive Assessment:")
        lines.append("  No suspicious-activity flags, behavioral ML outliers, or cross-artifact correlations were identified in the collected evidence.")
        lines.append("")

    if decoded:
        lines.append(f"Deobfuscated Commands & Payloads ({len(decoded)}):")
        for dec in decoded[:5]:
            lines.append(
                f"  • {dec['context']} ({dec['encoding']}, severity={dec['risk_severity'].upper()}): "
                f"{dec['decoded_text'][:160]}"
            )
        lines.append("")

    if bursts:
        lines.append(f"ML Temporal Activity Bursts ({len(bursts)}):")
        for b in bursts[:3]:
            lines.append(
                f"  • Window {b['window_start']} — {b['event_count']} events across "
                f"{', '.join(b['distinct_categories'])} (anomaly score {b['anomaly_score']:.2f})"
            )
        lines.append("")

    if ml_anomalies and not dets:
        lines.append(f"ML Behavioral Outliers ({len(ml_anomalies)}):")
        for a in ml_anomalies[:5]:
            lines.append(f"  • [{a['severity'].upper()}] {a['title']} — {a['description']}")
        lines.append("")

    if suggested_iocs:
        lines.append(f"AI-Extracted Candidate IOCs ({len(suggested_iocs)}):")
        for ioc in suggested_iocs[:5]:
            lines.append(f"  • {ioc['kind']}: {ioc['value']} (conf {ioc['confidence']:.2f}) — {ioc['rationale']}")
        lines.append("")

    lines.append("Prioritized Next Steps:")
    for idx, act in enumerate(actions, 1):
        lines.append(f"  {idx}. {act}")

    lines.append("")
    lines.append(f"Note: {DISCLAIMER}")

    exec_brief = (
        f"Host {bundle['hostname']} shows {risk_level} risk: "
        + (
            f"{len(phases)} ATT&CK phases detected ({', '.join(p['phase'] for p in phases)})"
            if phases
            else f"{len(flags)} heuristic flag(s) and {len(correlations)} correlation(s)"
        )
        + (f", {len(decoded)} decoded payload(s)" if decoded else "")
        + (f", {len(bursts)} ML timeline burst(s)." if bursts else ".")
    )

    return {
        "risk_level": risk_level,
        "risk_rationale": risk_rationale,
        "executive_brief": exec_brief,
        "narrative": "\n".join(lines),
        "source": f"Offline AI ({bundle.get('ml_engine', 'Forensic ML')})",
        "provider": "offline",
        "kill_chain_phases": phases,
        "prioritized_actions": actions,
        "decoded_payloads": decoded,
        "ml_anomalies": ml_anomalies,
        "timeline_bursts": bursts,
        "suggested_iocs": suggested_iocs,
        "disclaimer": DISCLAIMER,
    }


def _build_llm_summary_prompt(bundle: dict[str, Any], rule_risk: str, rule_rationale: str) -> str:
    payload = json.dumps(
        {
            "host": bundle["hostname"],
            "os": bundle.get("os"),
            "user": bundle.get("current_user"),
            "report_time": bundle["report_time"],
            "rule_assessment": f"{rule_risk} — {rule_rationale}",
            "detections": bundle.get("detections", [])[:20],
            "correlations": bundle.get("correlations", [])[:10],
            "ml_anomalies": bundle.get("ml_anomalies", [])[:10],
            "decoded_payloads": bundle.get("decoded_payloads", [])[:6],
            "timeline_bursts": bundle.get("timeline_bursts", [])[:5],
            "suspicious_flags": bundle.get("suspicious_flags", [])[:15],
            "recovery_triage": bundle.get("recovery_triage", [])[:5],
            "suggested_iocs": bundle.get("suggested_iocs", [])[:8],
        },
        indent=2,
        default=str,
    )
    with _CONFIG_LOCK:
        should_redact = _RUNTIME_CONFIG["redact"]
    if should_redact:
        payload = _redact_text(payload, {"Computer Name": bundle["hostname"], "Current User": bundle.get("current_user")})

    return (
        "You are a senior DFIR (Digital Forensics & Incident Response) AI analyst assisting a human examiner.\n"
        "Analyze ONLY the verified computed evidence bundle below. Never invent timestamps, IPs, filenames, or facts.\n\n"
        f"{payload}\n\n"
        "Write a concise, high-signal investigation brief (180-280 words) structured with:\n"
        "1. Executive Summary & Attack Story (chronological synthesis across phases, citing specific timestamps, PIDs, domains, USB/file names, or decoded PowerShell).\n"
        "2. Key Deobfuscation & ML Anomaly Insights (if decoded_payloads or timeline_bursts are present).\n"
        "3. 4-5 Concrete, Prioritized Next Steps (specific containment, recovery, and verification actions).\n"
        "Frame findings conservatively as indicators warranting verification rather than legal verdicts."
    )


def generate_summary(
    suspicious_flags=None,
    correlation_findings=None,
    system_info=None,
    *,
    evidence=None,
    detections=None,
    timeline_rows=None,
    ml_results=None,
    custody_status=None,
):
    """
    Main entry point. Runs offline ML & forensic synthesis first, then enriches
    with the configured LLM provider (Gemini / OpenAI / Anthropic / Ollama) if
    available, falling back cleanly to the rich offline AI synthesis.
    """
    bundle = build_summary_bundle(
        suspicious_flags,
        correlation_findings,
        system_info,
        detections=detections,
        ml_results=ml_results,
        evidence=evidence,
        timeline_rows=timeline_rows,
        custody_status=custody_status,
    )
    offline = _offline_ai_summary(bundle)

    prompt = _build_llm_summary_prompt(bundle, offline["risk_level"], offline["risk_rationale"])
    sys_prompt = "You are a precise DFIR forensic copilot. Be factual, concise, and cite only provided evidence."
    text, provider, model = _invoke_llm(prompt, system_prompt=sys_prompt, max_tokens=900)
    if text:
        offline["narrative"] = text + f"\n\nNote: {DISCLAIMER}"
        offline["source"] = f"AI-assisted ({provider}: {model})"
        offline["provider"] = provider
    return offline


# ------------------------------------------------------------------ Interactive Copilot Q&A

def _offline_answer_question(question: str, bundle: dict[str, Any], evidence: dict[str, Any] | None = None, timeline_rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """
    Deterministic evidence-grounded Q&A engine when no external LLM is configured.
    Routes the analyst's question by forensic intent and extracts exact matching
    records, citations, and next steps.
    """
    q = (question or "").strip().lower()
    evidence = evidence or {}
    timeline_rows = timeline_rows or []
    dets = bundle.get("detections", [])
    corrs = bundle.get("correlations", [])
    decoded = bundle.get("decoded_payloads", [])
    bursts = bundle.get("timeline_bursts", [])
    suggested = bundle.get("suggested_iocs", [])
    citations: list[str] = []
    sections: list[str] = []

    if any(w in q for w in ("powershell", "command", "script", "decode", "base64", "enc", "payload", "obfuscat")):
        if decoded:
            lines = ["Decoded Base64 / obfuscated payloads found in this case:"]
            for d in decoded:
                lines.append(f"- {d['context']} ({d['encoding']}, {d['risk_severity'].upper()}): `{d['decoded_text']}`")
                citations.append(d["context"])
            sections.append("\n".join(lines))
        ps = evidence.get("powershell-history") or {}
        susp_ps = ps.get("suspicious") if isinstance(ps, dict) else []
        if susp_ps:
            lines = ["Flagged PowerShell console history commands:"]
            for s in susp_ps[:6]:
                lines.append(f"- [{s.get('timestamp', '?')}] ({s.get('user', '?')}) `{s.get('command')}` — {', '.join(s.get('reasons', []))}")
            sections.append("\n".join(lines))
        ps_dets = [d for d in dets if "powershell" in d.get("title", "").lower() or d.get("technique_id") == "T1059.001"]
        for d in ps_dets:
            citations.append(d["id"])
        if not sections:
            sections.append("No encoded PowerShell or suspicious command-line payloads were found in the collected artifacts.")

    elif any(w in q for w in ("exfil", "usb", "steal", "leak", "upload", "cloud", "file", "recover", "delet", "carv")):
        usb = evidence.get("usb-history") or []
        if usb:
            lines = [f"USB devices recorded ({len(usb)}):"]
            for u in usb[:6]:
                lines.append(f"- {u.get('device_name')} ({u.get('vendor')}) last connected {u.get('last_connected')}")
            sections.append("\n".join(lines))
        exfil_dets = [d for d in dets if d.get("tactic") in ("Exfiltration", "Collection", "Defense Evasion")]
        if exfil_dets:
            lines = ["Collection / Exfiltration / Cleanup detections:"]
            for d in exfil_dets[:8]:
                lines.append(f"- [{d['id']}] {d['title']} ({d['technique_id']}) at {d.get('time') or 'unrecorded'}")
                citations.append(d["id"])
            sections.append("\n".join(lines))
        if bundle.get("recovery_triage"):
            lines = ["High-priority deleted/carved files:"]
            for r in bundle["recovery_triage"][:5]:
                lines.append(f"- {r['item']} (score {r['priority_score']:.2f}: {'; '.join(r['reasons'])})")
            sections.append("\n".join(lines))
        if not sections:
            sections.append("No USB storage exfiltration, cloud upload, or sensitive file deletion indicators were found.")

    elif any(w in q for w in ("network", "ip", "dns", "domain", "c2", "connect", "port", "dga")):
        conns = evidence.get("network-connections") or []
        ext_conns = [c for c in conns if ":" in str(c.get("remote_addr", ""))]
        if ext_conns:
            lines = [f"Active/recorded connections ({len(ext_conns)} with remote endpoints):"]
            for c in ext_conns[:8]:
                lines.append(f"- {c.get('process_name')} (PID {c.get('pid')}) -> {c.get('remote_addr')} [{c.get('status')}]")
            sections.append("\n".join(lines))
        if bundle.get("domain_scores"):
            lines = ["Suspicious / high-entropy DNS entries scored by ML:"]
            for ds in bundle["domain_scores"][:5]:
                lines.append(f"- {ds['hostname']} (score {ds['score']:.2f}, {ds['classification']}): {', '.join(ds['reasons'])}")
            sections.append("\n".join(lines))
        net_dets = [d for d in dets if d.get("tactic") == "Command and Control"]
        for d in net_dets:
            citations.append(d["id"])
        if not sections:
            sections.append("No external C2 connections or suspicious DNS patterns were observed.")

    elif any(w in q for w in ("timeline", "when", "chronolog", "sequence", "burst", "time", "happen")):
        if bursts:
            lines = ["ML-detected timeline activity bursts:"]
            for b in bursts:
                lines.append(f"- {b['window_start']} ({b['event_count']} events across {', '.join(b['distinct_categories'])}, score {b['anomaly_score']:.2f})")
            sections.append("\n".join(lines))
        if corrs:
            lines = ["Cross-artifact correlations:"]
            for c in corrs[:6]:
                lines.append(f"- {c['pattern']}: {c['description']}")
            sections.append("\n".join(lines))
        if timeline_rows:
            sample = sorted(timeline_rows, key=lambda r: r.get("time_str", ""))[:10]
            lines = ["Earliest chronological events (up to 10):"]
            for r in sample:
                lines.append(f"- {r.get('time_str')} [{r.get('category')}] {str(r.get('detail', ''))[:100]}")
            sections.append("\n".join(lines))
        if not sections:
            sections.append("No timestamped timeline events are available for this case yet.")

    elif any(w in q for w in ("custody", "integrity", "hash", "tamper", "ledger", "verify")):
        cs = bundle.get("custody_status") or {}
        if cs:
            sections.append(
                f"Chain-of-custody ledger status: valid={cs.get('valid')}, entries={cs.get('entries')}, "
                f"broken_at={cs.get('broken_at')}, legacy={cs.get('legacy', 0)}."
            )
        else:
            sections.append("Run 'Verify integrity' in the Custody tab to re-hash all stored evidence versions and validate every ledger link.")

    elif any(w in q for w in ("next", "remediat", "contain", "action", "step", "recommend", "do")):
        actions = _build_specific_actions(bundle)
        sections.append("Recommended prioritized actions:\n" + "\n".join(f"{i}. {a}" for i, a in enumerate(actions, 1)))
        if suggested:
            sections.append("Suggested IOCs to add & hunt:\n" + "\n".join(f"- {x['kind']}: {x['value']} ({x['rationale']})" for x in suggested[:5]))

    else:
        # General case overview / highest risk query
        phases = _synthesize_kill_chain(bundle)
        risk_level, rationale = _assess_overall_risk(bundle)
        sections.append(f"Case Assessment ({bundle['hostname']}): Risk={risk_level}. {rationale}")
        if phases:
            sections.append("Kill-chain breakdown:\n" + "\n".join(f"- {p['phase']} ({p['time_span']}): {', '.join(p['highlights'])}" for p in phases))
        top_dets = [d for d in dets if d.get("severity") in ("critical", "high")][:6]
        if top_dets:
            sections.append("Highest-severity detections:\n" + "\n".join(f"- [{d['id']}] ({d['severity'].upper()}) {d['title']} [{d['technique_id']}]" for d in top_dets))
            citations.extend(d["id"] for d in top_dets)
        if decoded:
            sections.append(f"Decoded payloads ({len(decoded)}): " + "; ".join(f"{d['context']} -> `{d['decoded_text'][:80]}`" for d in decoded[:3]))

    answer_text = "\n\n".join(sections) if sections else "No matching evidence found for that query."
    return {
        "answer": answer_text,
        "source": f"Offline AI ({bundle.get('ml_engine', 'Forensic ML')})",
        "provider": "offline",
        "citations": sorted(set(citations)),
    }


def answer_investigation_question(
    question: str,
    bundle: dict[str, Any],
    *,
    evidence: dict[str, Any] | None = None,
    timeline_rows: list[dict[str, Any]] | None = None,
    history: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """
    Answer an analyst's investigation question about a case, using the configured
    LLM provider when available or the offline evidence retrieval engine.
    """
    if not (question or "").strip():
        raise ValueError("Question cannot be empty")

    offline_resp = _offline_answer_question(question, bundle, evidence=evidence, timeline_rows=timeline_rows)
    chain = _resolve_provider_chain()
    if not chain:
        return offline_resp

    # Build grounded prompt including compact timeline slice + detections + offline retrieved context
    tl_sample = [
        f"{r.get('time_str')} | {r.get('category')} | {str(r.get('detail', ''))[:110]}"
        for r in (timeline_rows or [])[:45]
    ]
    ctx = json.dumps(
        {
            "host": bundle["hostname"],
            "user": bundle.get("current_user"),
            "detections": bundle.get("detections", [])[:25],
            "correlations": bundle.get("correlations", [])[:10],
            "ml_anomalies": bundle.get("ml_anomalies", [])[:10],
            "decoded_payloads": bundle.get("decoded_payloads", [])[:6],
            "timeline_bursts": bundle.get("timeline_bursts", [])[:5],
            "suggested_iocs": bundle.get("suggested_iocs", [])[:8],
            "custody_status": bundle.get("custody_status"),
            "timeline_sample": tl_sample,
        },
        indent=2,
        default=str,
    )
    with _CONFIG_LOCK:
        if _RUNTIME_CONFIG["redact"]:
            ctx = _redact_text(ctx, {"Computer Name": bundle["hostname"], "Current User": bundle.get("current_user")})

    hist_str = ""
    if history:
        hist_str = "\nRecent conversation:\n" + "\n".join(
            f"{m.get('role', 'user').upper()}: {str(m.get('content', ''))[:300]}"
            for m in history[-4:]
        ) + "\n"

    prompt = (
        "Answer the DFIR analyst's question using ONLY the verified forensic case context below. "
        "Cite detection IDs (e.g., D001), timestamps, or artifact names whenever relevant. "
        "If something is not present in the evidence, state clearly that it was not observed.\n\n"
        f"CASE CONTEXT:\n{ctx}\n{hist_str}\nANALYST QUESTION:\n{question.strip()}"
    )
    text, provider, model = _invoke_llm(
        prompt,
        system_prompt="You are a careful digital forensics AI copilot. Never fabricate evidence.",
        max_tokens=800,
    )
    if text:
        return {
            "answer": text,
            "source": f"AI-assisted ({provider}: {model})",
            "provider": provider,
            "citations": offline_resp["citations"],
        }
    return offline_resp


def analyze_command_snippet(snippet: str) -> dict[str, Any]:
    """
    Decode and analyze an arbitrary command line, script, or Base64 blob.
    Works completely offline and enriches with an LLM explanation if configured.
    """
    text = (snippet or "").strip()
    if not text:
        raise ValueError("Command snippet cannot be empty")

    decoded = decode_encoded_commands(text)
    low = text.lower()
    lolbins_found = [lb for lb in sorted(LOLBINS) if lb in low]
    urls = re.findall(r"https?://[^\s'\"<>]+", text, re.I)
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)

    risk = "Low"
    if decoded:
        sevs = [d["risk_severity"] for d in decoded]
        if "critical" in sevs:
            risk = "Critical"
        elif "high" in sevs:
            risk = "High"
        else:
            risk = "Medium"
    elif any(k in low for k in ("mimikatz", "sekurlsa", "vssadmin delete", "amsi", "downloadstring", "iex ", "invoke-expression")):
        risk = "High"
    elif lolbins_found or urls:
        risk = "Medium"

    explanation = (
        f"Risk assessment: {risk}. "
        + (f"Decoded {len(decoded)} Base64 payload(s). " if decoded else "No Base64 payload detected. ")
        + (f"LOLBins referenced: {', '.join(lolbins_found)}. " if lolbins_found else "")
        + (f"Network indicators: {', '.join(urls + ips)}." if (urls or ips) else "")
    ).strip()

    llm_note, provider, model = _invoke_llm(
        "Briefly explain what this command/payload does from a DFIR perspective, list any MITRE ATT&CK techniques, "
        f"and give 2 verification steps:\n\nCommand:\n{text[:1500]}\n\nDecoded:\n{json.dumps(decoded, default=str)}",
        system_prompt="You are a DFIR malware and command-line analyst. Be concise and accurate.",
        max_tokens=450,
    )
    if llm_note:
        explanation = llm_note

    return {
        "risk": risk,
        "decoded_payloads": decoded,
        "lolbins": lolbins_found,
        "urls": urls[:10],
        "ips": ips[:10],
        "explanation": explanation,
        "source": f"AI-assisted ({provider}: {model})" if provider else "Offline Deobfuscator",
    }


if __name__ == "__main__":
    fake_flags = [
        "Odd-hour activity: Failed Login (4625) at 2026-07-20 02:10:00",
        "Failed login cluster: 3 failed logins within 10 min starting 2026-07-20 02:10:00",
    ]
    fake_correlations = [
        {
            "pattern": "USB followed by file/browser activity",
            "description": "USB device activity at 2026-06-25 04:57:23 was followed by browser activity.",
        }
    ]
    fake_sys_info = {"Computer Name": "TEST-PC", "Report Generated": "2026-07-28 10:00:00"}

    summary = generate_summary(fake_flags, fake_correlations, fake_sys_info)
    print(f"Source: {summary['source']}")
    print(f"Risk level: {summary['risk_level']}\n")
    print(summary["narrative"])
