"""Read Windows routing, interface configuration, and neighbor information."""
import ctypes
import ipaddress
import json
import os
import re
import subprocess
from ctypes import wintypes

import psutil


def run_windows(executable, *args, timeout=15):
    if os.name != "nt":
        raise RuntimeError("Network collection requires Windows 10 or 11.")
    return subprocess.run(
        [executable, *args], capture_output=True, text=True, errors="replace",
        timeout=timeout, encoding="utf-8" if executable == "powershell.exe" else None, creationflags=subprocess.CREATE_NO_WINDOW,
    )


def interfaces():
    script = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
$profiles = @{}
Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { $profiles[[int]$_.InterfaceIndex] = $_.Name }
$adapters = @{}
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $adapters[[int]$_.ifIndex] = $_ }
$list = @(Get-NetIPConfiguration | ForEach-Object {
  $cfg = $_
  $adapter = $adapters[[int]$cfg.InterfaceIndex]
  $route = $routes | Where-Object InterfaceIndex -eq $cfg.InterfaceIndex | Sort-Object RouteMetric | Select-Object -First 1
  $ip = $cfg.IPv4Address | Select-Object -First 1
  if ($ip) {
    $metric = if ($route) { [int]$route.RouteMetric + [int]$cfg.NetIPv4Interface.InterfaceMetric } else { 999999 }
    [pscustomobject]@{
      id = [string]$cfg.InterfaceIndex; name = $cfg.InterfaceAlias
      ip = [string]$ip.IPAddress; prefix = [int]$ip.PrefixLength; profile = [string]$profiles[[int]$cfg.InterfaceIndex]
      gateway = [string]$route.NextHop; metric = $metric
      dns = @($cfg.DNSServer | ForEach-Object ServerAddresses)
      guid = [string]$adapter.InterfaceGuid; mac = [string]$adapter.MacAddress; media = [string]$adapter.NdisPhysicalMedium
      status = [string]$adapter.Status; speed = [string]$adapter.LinkSpeed; if_type = [int]$adapter.ifType
    }
  }
})
ConvertTo-Json -InputObject $list -Compress -Depth 4
"""
    result = run_windows("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
    if result.returncode:
        raise RuntimeError("Windows could not read IPv4 interface configuration.")
    values = json.loads(result.stdout)
    active = []
    for item in values:
        if item["status"] not in ("Up", ""):
            continue
        subnet = ipaddress.ip_interface(f'{item["ip"]}/{item["prefix"]}').network
        item.update(subnet=str(subnet), mask=str(subnet.netmask), mac=normalize_mac(item["mac"]))
        media = item["media"].lower()
        item["connection"] = "Wi-Fi" if "802.11" in media or "wireless" in media or item["if_type"] == 71 else (
            "Ethernet" if "802.3" in media or "ethernet" in media or item["if_type"] == 6 else None
        )
        active.append(item)
    return sorted(active, key=lambda item: item["metric"])


def normalize_mac(value):
    compact = re.sub(r"[:-]", "", str(value)).lower()
    if not re.fullmatch(r"[0-9a-f]{12}", compact) or compact == "0" * 12 or int(compact[:2], 16) & 1:
        return None
    return ":".join(compact[i:i + 2] for i in range(0, 12, 2))


def neighbors(adapter):
    index = int(adapter["id"])
    script = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
        "ConvertTo-Json -InputObject @(Get-NetNeighbor -AddressFamily IPv4 "
        f"-InterfaceIndex {index} -ErrorAction SilentlyContinue | "
        "Select-Object IPAddress, LinkLayerAddress, @{n='State';e={$_.State.ToString()}}) -Compress"
    )
    result = run_windows("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
    if result.returncode:
        raise RuntimeError("Windows could not read the IPv4 neighbor table.")
    subnet = ipaddress.ip_network(adapter["subnet"])
    devices = []
    for row in json.loads(result.stdout):
        address = ipaddress.ip_address(row["IPAddress"])
        mac = normalize_mac(row["LinkLayerAddress"])
        if mac and address in subnet and row["State"] in {"Reachable", "Stale", "Delay", "Probe", "Permanent"}:
            devices.append({
                "ip": str(address), "mac": mac, "neighbor_state": row["State"],
                "live": True if row["State"] == "Reachable" else None, "source": "Windows ARP cache",
            })
    return devices


def counters(adapter):
    stats = psutil.net_io_counters(pernic=True).get(adapter["name"])
    return dict(stats._asdict()) if stats else {}


class EchoReply(ctypes.Structure):
    _fields_ = [
        ("address", wintypes.DWORD), ("status", wintypes.DWORD),
        ("round_trip", wintypes.DWORD), ("size", wintypes.WORD),
        ("reserved", wintypes.WORD), ("data", ctypes.c_void_p),
    ]


def ping(address, bind):
    """Send one IPv4 echo with the selected Windows interface source address."""
    target = int.from_bytes(ipaddress.IPv4Address(address).packed, "little")
    source = int.from_bytes(ipaddress.IPv4Address(bind).packed, "little")
    helper = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
    helper.IcmpCreateFile.restype = wintypes.HANDLE
    helper.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    send = helper.IcmpSendEcho2Ex
    send.argtypes = [
        wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ]
    send.restype = wintypes.DWORD
    handle = helper.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        payload = ctypes.create_string_buffer(b"Network Radar")
        reply = ctypes.create_string_buffer(512)
        count = send(handle, None, None, None, source, target, payload, 13,
                     None, reply, len(reply), 350)
        response = EchoReply.from_buffer(reply)
        if count and response.status == 0 and response.address == target:
            return True, int(response.round_trip)
        return False, None
    finally:
        helper.IcmpCloseHandle(handle)
