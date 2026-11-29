"""
system_info.py
Collects basic system information: computer name, OS version, current user, date/time.
"""

import platform
import socket
import getpass
from datetime import datetime


def get_system_info():
    """
    Returns a dictionary of basic system information.
    """
    info = {
        "Computer Name": socket.gethostname(),
        "Windows Version": platform.platform(),
        "OS Release": platform.release(),
        "OS Version Detail": platform.version(),
        "Machine Architecture": platform.machine(),
        "Current User": getpass.getuser(),
        "Report Generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    return info


def print_system_info(info):
    print("System Information")
    print("-" * 18)
    for key, value in info.items():
        print(f"{key:20}: {value}")
    print()


if __name__ == "__main__":
    data = get_system_info()
    print_system_info(data)
