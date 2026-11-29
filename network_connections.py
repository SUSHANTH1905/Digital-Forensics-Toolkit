"""
network_connections.py
Takes a snapshot of active network connections using psutil - useful for
spotting unexpected outbound connections, listening ports, or processes
talking to unfamiliar remote addresses.

This is a point-in-time snapshot, not a log - it only shows what's connected
right now, unlike the other artifact types here which are historical.
"""

import psutil


def get_network_connections(kind="inet"):
    """
    Returns a list of dicts:
        {"proto": ..., "local_addr": ..., "remote_addr": ..., "status": ...,
         "pid": ..., "process_name": ...}
    `kind` is passed to psutil.net_connections() - "inet" covers TCP/UDP,
    IPv4/IPv6.
    """
    connections = []

    try:
        conns = psutil.net_connections(kind=kind)
    except (psutil.AccessDenied, PermissionError):
        print("[!] Permission denied reading network connections. Try running as Administrator.")
        return connections
    except Exception as e:
        print(f"[!] Error reading network connections: {e}")
        return connections

    for c in conns:
        proto = "TCP" if c.type == 1 else "UDP"
        local_addr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        remote_addr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""

        process_name = "Unknown"
        if c.pid:
            try:
                process_name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                process_name = "Unknown"

        connections.append(
            {
                "proto": proto,
                "local_addr": local_addr,
                "remote_addr": remote_addr,
                "status": c.status,
                "pid": c.pid or "",
                "process_name": process_name,
            }
        )

    return connections


def print_network_connections(connections):
    print("Network Connections")
    print("-" * 19)
    if not connections:
        print("  (no data found - permission denied, or no active connections)")
    for c in connections:
        remote = c["remote_addr"] or "-"
        print(
            f"  {c['proto']:4} {c['local_addr']:22} -> {remote:22} "
            f"[{c['status']}]  PID {c['pid']} ({c['process_name']})"
        )
    print()


if __name__ == "__main__":
    data = get_network_connections()
    print_network_connections(data)
