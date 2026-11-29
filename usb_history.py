"""
usb_history.py
Lists previously connected USB storage devices by reading the Windows registry.

Key registry paths:
  HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR
    -> Contains device class entries (e.g. Disk&Ven_SanDisk&Prod_Cruzer)
       Each has a subkey per unique device with a "FriendlyName" value.

  HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\<device>\\<instance>\\Properties\\...\\0064
    -> Contains last-connected timestamp (not always present depending on Windows version)

This module uses `winreg`, which is only available on Windows. On non-Windows
systems it degrades gracefully and returns an empty list (useful for dev/testing
on Linux/Mac, e.g. while building this on a Raspberry Pi lab).
"""

import sys

USBSTOR_PATH = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"


def get_usb_history():
    """
    Returns a list of dicts: [{"device_name": ..., "vendor": ..., "last_connected": ...}]
    """
    devices = []

    if sys.platform != "win32":
        print("[!] USB history collection requires Windows (winreg). Skipping.")
        return devices

    import winreg  # noqa: local import, Windows-only module

    try:
        usbstor_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USBSTOR_PATH)
    except FileNotFoundError:
        return devices

    index = 0
    while True:
        try:
            device_class = winreg.EnumKey(usbstor_key, index)
        except OSError:
            break
        index += 1

        # device_class looks like: Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00
        vendor = "Unknown"
        product = device_class
        parts = device_class.split("&")
        for part in parts:
            if part.lower().startswith("ven_"):
                vendor = part[4:].replace("_", " ")
            if part.lower().startswith("prod_"):
                product = part[5:].replace("_", " ")

        device_class_path = f"{USBSTOR_PATH}\\{device_class}"
        try:
            device_class_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, device_class_path
            )
        except FileNotFoundError:
            continue

        instance_index = 0
        while True:
            try:
                instance_name = winreg.EnumKey(device_class_key, instance_index)
            except OSError:
                break
            instance_index += 1

            instance_path = f"{device_class_path}\\{instance_name}"
            friendly_name = product
            last_connected = "Unknown"

            try:
                instance_key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, instance_path
                )
                try:
                    friendly_name, _ = winreg.QueryValueEx(
                        instance_key, "FriendlyName"
                    )
                except FileNotFoundError:
                    pass

                # Last-write time of the registry key is a decent proxy for
                # "last connected" when the Properties timestamp isn't present.
                _, _, last_write = winreg.QueryInfoKey(instance_key)
                if last_write:
                    from datetime import datetime, timedelta
                    windows_epoch = datetime(1601, 1, 1)
                    last_connected_dt = windows_epoch + timedelta(
                        microseconds=last_write / 10
                    )
                    last_connected = last_connected_dt.strftime("%Y-%m-%d %H:%M:%S")
            except FileNotFoundError:
                pass

            devices.append(
                {
                    "device_name": friendly_name,
                    "vendor": vendor,
                    "serial_instance": instance_name,
                    "last_connected": last_connected,
                }
            )

    return devices


def print_usb_history(devices):
    print("USB Devices")
    print("-" * 11)
    if not devices:
        print("  (no data found - not running on Windows, or no USB history)")
    for d in devices:
        print(f"  {d['device_name']}  |  Vendor: {d['vendor']}  |  Last Connected: {d['last_connected']}")
    print()


if __name__ == "__main__":
    data = get_usb_history()
    print_usb_history(data)
