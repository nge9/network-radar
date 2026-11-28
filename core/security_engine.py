"""Generate defensive alerts from observed state transitions."""
from collections import defaultdict


def inspect(current, previous, gateway, old_gateway, config, old_config, flaps):
    alerts = []

    def add(code, severity, title, device, evidence, explanation, action):
        alerts.append(dict(code=code, severity=severity, title=title, device=device,
                           evidence=evidence, explanation=explanation, action=action))

    addresses = defaultdict(set)
    for row in current:
        if row.get("mac"):
            addresses[row["ip"]].add(row["mac"])
    prior = {row["ip"]: row for row in previous if row.get("mac")}
    for address, macs in addresses.items():
        if len(macs) > 1:
            add("duplicate", "high", "Conflicting IPv4 observations", address, sorted(macs),
                "Multiple MAC addresses were observed for one IPv4 address within the scan window. A lease change, conflict, or spoofing could explain the evidence.",
                "Compare the ARP observations with DHCP leases and inspect the affected switch ports.")
        elif address in prior and prior[address]["mac"] not in macs and address != config.get("gateway"):
            add("security", "medium", "IPv4 address associated with a different MAC", address,
                [prior[address]["mac"], *sorted(macs)],
                "DHCP reassignment, privacy addressing, or ARP impersonation may explain this change.",
                "Check DHCP lease history and confirm the new MAC with the device owner.")
    if gateway and old_gateway and gateway != old_gateway:
        add("gateway", "high", "Gateway MAC changed", config["gateway"], [old_gateway, gateway],
            "The default gateway address resolved to a different MAC. Router replacement, failover, and ARP impersonation can cause this.",
            "Verify the gateway MAC against your router or managed switch records.")
    if old_config and config != old_config:
        add("security", "medium", "Network configuration changed", config.get("ip"),
            {"previous": old_config, "current": config},
            "Windows reported a change to its IPv4 configuration.", "Check the adapter and expected DHCP configuration.")
    for ip, count in flaps.items():
        if count >= 4:
            add("security", "medium", "Repeated connectivity transitions", ip, {"transitions": count, "window_minutes": 10},
                "The device alternated between responsive and unobserved several times.",
                "Check sleep settings, Wi-Fi signal, and DHCP lease stability.")
    return alerts
