"""Read the host's associated access point via the Windows Native Wi-Fi API."""
import ctypes
import math
import statistics
from collections import deque
from ctypes import wintypes
from uuid import UUID


class Interface(ctypes.Structure):
    _fields_ = [("guid", ctypes.c_ubyte * 16), ("description", wintypes.WCHAR * 256), ("state", wintypes.DWORD)]


class Association(ctypes.Structure):
    _fields_ = [
        ("ssid_size", wintypes.DWORD), ("ssid", ctypes.c_ubyte * 32), ("bss_type", wintypes.DWORD),
        ("bssid", ctypes.c_ubyte * 6), ("phy", wintypes.DWORD), ("phy_index", wintypes.DWORD),
        ("quality", wintypes.DWORD), ("rx", wintypes.DWORD), ("tx", wintypes.DWORD),
    ]


class Connection(ctypes.Structure):
    _fields_ = [("state", wintypes.DWORD), ("mode", wintypes.DWORD),
                ("profile", wintypes.WCHAR * 256), ("association", Association)]


def access_point(interface_guid):
    guid = UUID(interface_guid).bytes_le
    wlan = ctypes.WinDLL("wlanapi.dll")
    handle = wintypes.HANDLE()
    version = wintypes.DWORD()
    error = wlan.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle))
    if error:
        raise OSError(f"Windows Wi-Fi API returned {error}.")
    interfaces = ctypes.c_void_p()
    connection = ctypes.c_void_p()
    rssi = ctypes.c_void_p()
    try:
        error = wlan.WlanEnumInterfaces(handle, None, ctypes.byref(interfaces))
        if error:
            raise OSError(f"Windows Wi-Fi enumeration returned {error}.")
        count = wintypes.DWORD.from_address(interfaces.value).value
        for index in range(count):
            item = Interface.from_address(interfaces.value + 8 + index * ctypes.sizeof(Interface))
            if item.state == 1 and bytes(item.guid) == guid:
                break
        else:
            return {}
        size = wintypes.DWORD()
        error = wlan.WlanQueryInterface(handle, ctypes.byref(item.guid), 7, None,
                                       ctypes.byref(size), ctypes.byref(connection), None)
        if error:
            raise OSError(f"Associated Wi-Fi information unavailable (Windows error {error}).")
        association = Connection.from_address(connection.value).association
        result = {
            "ssid": bytes(association.ssid[:association.ssid_size]).decode("utf-8", errors="replace"),
            "bssid": ":".join(f"{item:02x}" for item in association.bssid),
            "quality": int(association.quality),
        }
        if not wlan.WlanQueryInterface(handle, ctypes.byref(item.guid), 0x10000102, None,
                                       ctypes.byref(size), ctypes.byref(rssi), None) and size.value >= 4:
            measured = wintypes.LONG.from_address(rssi.value).value
            if -120 <= measured <= -10:
                result["rssi"] = measured
        return result
    finally:
        for pointer in (rssi, connection, interfaces):
            if pointer.value:
                wlan.WlanFreeMemory(pointer)
        wlan.WlanCloseHandle(handle, None)


class Proximity:
    def __init__(self):
        self.bssid = None
        self.samples = deque(maxlen=7)

    def update(self, point, reference, exponent):
        if point.get("bssid") != self.bssid:
            self.bssid = point.get("bssid")
            self.samples.clear()
        if point.get("rssi") is None:
            self.samples.clear()
            return point
        self.samples.append(point["rssi"])
        if len(self.samples) >= 3 and statistics.pstdev(self.samples) <= 8:
            median = statistics.median(self.samples)
            distance = math.pow(10, (reference - median) / (10 * exponent))
            point.update(filtered_rssi=median, proximity_m=round(distance, 1))
        return point
