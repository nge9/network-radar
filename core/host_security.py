"""Defensive Windows configuration checks and host socket metadata."""
import ipaddress
import json
import socket

import psutil

from .database import now
from .network import run_windows


def firewall():
    script = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
ConvertTo-Json -Compress -InputObject @(Get-NetFirewallProfile -PolicyStore ActiveStore |
    ForEach-Object {
        [pscustomobject]@{name=[string]$_.Name; enabled=[string]$_.Enabled;
          inbound=[string]$_.DefaultInboundAction; outbound=[string]$_.DefaultOutboundAction}
    })
"""
    result = run_windows("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
    if result.returncode:
        raise RuntimeError("Windows firewall policy is unavailable. Check local permissions or administrator policy.")
    return json.loads(result.stdout)


def audit(adapter):
    profiles, checks = [], []
    try:
        profiles = firewall()
    except (RuntimeError, OSError, ValueError) as exc:
        checks.append({"title": "Windows firewall policy", "status": "Unavailable",
                       "detail": str(exc), "action": "Open Windows Security and review Firewall & network protection."})
    for profile in profiles:
        name = profile["name"]
        enabled = profile["enabled"].casefold()
        if enabled == "false":
            checks.append({"title": f"{name} firewall profile disabled", "status": "Review",
                           "detail": "The effective policy reports this profile is disabled. It may be inactive.",
                           "action": "Verify which profile applies and follow your organization's firewall policy."})
        elif enabled == "true" and profile["inbound"].casefold() == "allow":
            checks.append({"title": f"{name} firewall allows inbound traffic by default", "status": "Review",
                           "detail": "Specific firewall rules can override the profile default.",
                           "action": "Review approved inbound exceptions and the default profile policy."})
    return {"updated": now(), "adapter": adapter["name"] if adapter else None,
            "profiles": profiles, "checks": checks}


def endpoint(address):
    if not address:
        return None
    return {"ip": address.ip, "port": address.port}


def classify(address):
    if not address:
        return "Unconnected"
    ip = ipaddress.ip_address(address["ip"].split("%")[0])
    if ip.is_loopback:
        return "Loopback"
    if ip.is_multicast:
        return "Multicast"
    return "Public address" if ip.is_global else "Non-public address"


def connections():
    """Enumerate current sockets without capturing packets or request contents."""
    try:
        sockets = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        raise PermissionError("Windows did not grant access to host connection metadata.") from exc
    processes = {}
    output = []
    for item in sockets:
        if item.pid and item.pid not in processes:
            try:
                processes[item.pid] = psutil.Process(item.pid).name()
            except (psutil.Error, OSError):
                processes[item.pid] = None
        local, remote = endpoint(item.laddr), endpoint(item.raddr)
        output.append({
            "protocol": "TCP" if item.type == socket.SOCK_STREAM else "UDP",
            "family": "IPv6" if item.family == socket.AF_INET6 else "IPv4",
            "local": local, "remote": remote, "state": item.status if item.status != psutil.CONN_NONE else None,
            "pid": item.pid, "process": processes.get(item.pid), "remote_scope": classify(remote),
        })
    output.sort(key=lambda row: (row["local"]["port"] if row["local"] else 0, row["pid"] or 0))
    return {"updated": now(), "total": len(output), "rows": output}
