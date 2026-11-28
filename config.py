"""Application defaults and per-user data directory."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("LOCALAPPDATA") or ROOT / "data") / "Network Radar"
DEFAULTS = {
    "adapter": "", "interval": 30, "rate": 4, "budget": 32,
    "authorized": False, "icmp": False, "mdns": False,
    "internet_location": False, "tiles": False, "consented_sharing": False, "retention": 30,
    "signal_reference": -45, "signal_exponent": 3,
    "notifications": {
        key: True for key in
        ("new", "unknown", "trusted_offline", "security", "gateway", "duplicate", "error")
    },
}
