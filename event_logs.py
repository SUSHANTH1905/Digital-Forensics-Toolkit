"""
event_logs.py
Collects key Windows Event Log entries:
  - 4624: Successful logon
  - 4625: Failed logon
  - 6005: Event log service started (system startup)
  - 6006: Event log service stopped (system shutdown)

Two modes are supported:
  1. Live mode (Windows only, requires admin): reads directly from the Security
     and System logs using pywin32 (win32evtlog).
  2. Offline mode (cross-platform): parses an exported .evtx file using
     python-evtx, useful for analyzing evidence collected from another machine.
"""

import sys

TARGET_EVENT_IDS = {
    4624: "Successful Login",
    4625: "Failed Login",
    6005: "System Startup",
    6006: "System Shutdown",
    # Extended IDs (used by the web app's ATT&CK detection engine)
    1102: "Audit Log Cleared",
    4698: "Scheduled Task Created",
    4720: "User Account Created",
    4732: "Member Added to Security-Enabled Local Group",
    7045: "Service Installed",
}


def get_event_logs_live(max_events=200):
    """
    Reads Security + System logs live from the local Windows machine.
    Requires running as Administrator.
    """
    events = []

    if sys.platform != "win32":
        print("[!] Live event log collection requires Windows. Skipping.")
        return events

    import win32evtlog  # noqa: local import, Windows-only (pywin32)

    logs_to_check = {
        "Security": [4624, 4625, 1102, 4698, 4720, 4732],
        "System": [6005, 6006, 7045],
    }

    for log_type, ids in logs_to_check.items():
        try:
            handle = win32evtlog.OpenEventLog(None, log_type)
        except Exception as e:
            print(f"[!] Could not open {log_type} log: {e}")
            continue

        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        count = 0

        while count < max_events:
            records = win32evtlog.ReadEventLog(handle, flags, 0)
            if not records:
                break
            for record in records:
                event_id = record.EventID & 0xFFFF  # mask off qualifier bits
                if event_id in ids:
                    events.append(
                        {
                            "event_id": event_id,
                            "description": TARGET_EVENT_IDS.get(event_id, "Unknown"),
                            "time_generated": record.TimeGenerated.strftime(
                                "%Y-%m-%d %H:%M:%S"
                            ),
                            "source": record.SourceName,
                        }
                    )
                    count += 1
                    if count >= max_events:
                        break
        win32evtlog.CloseEventLog(handle)

    return events


def get_event_logs_from_file(evtx_path, max_events=200):
    """
    Parses a saved .evtx file (e.g. exported evidence) using python-evtx.
    Works cross-platform.
    """
    events = []
    try:
        from Evtx.Evtx import Evtx
        import xml.etree.ElementTree as ET
    except ImportError:
        print("[!] python-evtx not installed. Run: pip install python-evtx")
        return events

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    try:
        with Evtx(evtx_path) as log:
            for record in log.records():
                xml_str = record.xml()
                root = ET.fromstring(xml_str)

                event_id_el = root.find(".//e:EventID", ns)
                time_el = root.find(".//e:TimeCreated", ns)

                if event_id_el is None:
                    continue

                event_id = int(event_id_el.text)
                if event_id not in TARGET_EVENT_IDS:
                    continue

                time_str = (
                    time_el.attrib.get("SystemTime", "Unknown")
                    if time_el is not None
                    else "Unknown"
                )

                events.append(
                    {
                        "event_id": event_id,
                        "description": TARGET_EVENT_IDS[event_id],
                        "time_generated": time_str,
                        "source": evtx_path,
                    }
                )

                if len(events) >= max_events:
                    break
    except Exception as e:
        print(f"[!] Error parsing {evtx_path}: {e}")

    return events


def get_event_logs(evtx_path=None, max_events=200):
    """
    Convenience wrapper: if evtx_path is given, parse that file (offline mode).
    Otherwise attempt live collection (Windows only).
    """
    if evtx_path:
        return get_event_logs_from_file(evtx_path, max_events)
    return get_event_logs_live(max_events)


def print_event_logs(events):
    print("Windows Event Logs")
    print("-" * 19)
    if not events:
        print("  (no data found)")
    for e in events:
        print(f"  {e['event_id']} - {e['description']}  |  {e['time_generated']}")
    print()


if __name__ == "__main__":
    data = get_event_logs()
    print_event_logs(data)
