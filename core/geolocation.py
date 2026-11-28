"""Optional coarse IP geolocation with explicit external-service opt-in."""
import ipaddress
import json
from urllib.request import Request, urlopen

from .database import now


def approximate():
    request = Request("https://ipwho.is/", headers={"User-Agent": "Network Radar/1.0"})
    with urlopen(request, timeout=6) as response:
        value = json.loads(response.read(65536))
    if not value.get("success"):
        raise RuntimeError("IP geolocation provider did not return a result.")
    address = ipaddress.ip_address(value["ip"])
    if not address.is_global:
        raise RuntimeError("IP geolocation provider returned a non-public address.")
    lat, lon = float(value["latitude"]), float(value["longitude"])
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise RuntimeError("IP geolocation coordinates are invalid.")
    return {
        "lat": lat, "lon": lon, "accuracy": None, "source": "ipwho.is public IP",
        "confidence": "Low", "kind": "Shared estimate", "updated": now(),
        "ip": str(address), "country": value.get("country"), "region": value.get("region"),
        "city": value.get("city"), "isp": value.get("connection", {}).get("isp"),
    }
