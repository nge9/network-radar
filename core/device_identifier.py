"""Attribute device identity only to evidence actually collected."""
import csv
import socket
from pathlib import Path

CATEGORIES = {
    "_ipp._tcp.local.": "Printer", "_ipps._tcp.local.": "Printer",
    "_googlecast._tcp.local.": "Media device", "_airplay._tcp.local.": "Media device",
    "_hap._tcp.local.": "IoT device", "_workstation._tcp.local.": "Computer",
}


def load_oui(path: Path):
    if not path.exists():
        return {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return {row["Assignment"].upper(): row["Organization Name"] for row in csv.DictReader(stream)}


def identify(row, adapter, services, oui):
    local = row["ip"] == adapter["ip"]
    gateway = row["ip"] == adapter["gateway"]
    service = services.get(row["ip"], {})
    mac = row.get("mac")
    vendor = None
    if mac and not (int(mac[:2], 16) & 2):
        vendor = oui.get(mac.replace(":", "")[:6].upper())
    return {
        "hostname": socket.gethostname() if local else row.get("hostname") or service.get("hostname"),
        "hostname_source": "Operating system" if local else row.get("hostname_source") if row.get("hostname") else (
            "mDNS advertisement" if service.get("hostname") else None
        ),
        "manufacturer": vendor, "category": "Router" if gateway else "Computer" if local else service.get("category", "Unknown"),
        "category_source": "Default route" if gateway else "Local host" if local else service.get("service"),
        "model": None, "os": "Windows" if local else None, "host": local, "gateway": gateway,
        "confidence": "Confirmed role" if local or gateway else "Estimated category" if service.get("category") else (
            "Address observed" if mac else "IP observed"
        ),
        "connection": adapter["connection"] if local else None,
    }
