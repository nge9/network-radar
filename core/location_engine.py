"""Permission-controlled Windows host location and shared network estimates."""
import asyncio
import math
import json
from datetime import datetime, timedelta, timezone

from .database import now


async def windows_position(request_access):
    from winsdk.windows.devices.geolocation import Geolocator, GeolocationAccessStatus
    state = await request_access(Geolocator.request_access_async)
    if state != GeolocationAccessStatus.ALLOWED:
        raise PermissionError("Windows location access is unavailable or denied.")
    locator = Geolocator()
    position = await locator.get_geoposition_async()
    coordinate = position.coordinate
    point = coordinate.point.position
    lat, lon, accuracy = float(point.latitude), float(point.longitude), float(coordinate.accuracy)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180 and math.isfinite(accuracy) and accuracy >= 0):
        raise ValueError("Windows returned invalid location measurements.")
    return {"lat": lat, "lon": lon, "accuracy": accuracy, "source": "Windows Location Services",
            "confidence": "OS-reported accuracy", "kind": "Measured host position",
            "updated": coordinate.timestamp.isoformat() if coordinate.timestamp else now()}


def request_host_position(request_access):
    return asyncio.run(asyncio.wait_for(windows_position(request_access), timeout=20))


def parse_shared(payload):
    if not isinstance(payload, str) or len(payload) > 1500:
        raise ValueError("Paste one valid location record.")
    try:
        data = json.loads(payload)
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError
        lat, lon, accuracy = (data[key] for key in ("latitude", "longitude", "accuracy"))
        if any(type(item) not in (float, int) or not math.isfinite(item) for item in (lat, lon, accuracy)):
            raise ValueError
        if not (-90 <= lat <= 90 and -180 <= lon <= 180 and 0 <= accuracy <= 2_000_000):
            raise ValueError
        when = datetime.fromisoformat(data["measured_at"].replace("Z", "+00:00"))
        current = datetime.now(timezone.utc)
        if not current - timedelta(minutes=30) <= when <= current + timedelta(minutes=2):
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise ValueError("Use a valid location record captured within the last 30 minutes.") from exc
    return {"lat": lat, "lon": lon, "accuracy": accuracy, "source": "Consented browser location record",
            "confidence": "Browser-reported accuracy; device association declared by operator",
            "kind": "Shared device measurement", "updated": when.isoformat()}


def best_for(row, host, shared, consented=None):
    if row["host"] and host:
        return host
    return consented or shared
