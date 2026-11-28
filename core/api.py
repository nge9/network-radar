"""Narrow, validated PyWebView bridge returning JSON-compatible data."""
from functools import wraps
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path

from config import DEFAULTS
from .database import now
from . import host_security
from .location_engine import best_for, parse_shared, request_host_position
from .reports import export, redact


def boundary(function):
    @wraps(function)
    def invoke(*args, **kwargs):
        try:
            return {"ok": True, "data": function(*args, **kwargs)}
        except (ValueError, PermissionError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception:
            logging.exception("Desktop command failed: %s", function.__name__)
            return {"ok": False, "error": "The operation failed. See the Network Radar application log."}
    return invoke


class API:
    def __init__(self, database, monitor):
        self._database = database
        self._monitor = monitor
        self._window = None
        self._fullscreen = False
        self._maximized = False
        self._shared_records = {}

    @boundary
    def snapshot(self):
        with self._monitor.lock:
            scope = self._monitor.scope
            shared, host = self._monitor.shared, self._monitor.host
            adapter = self._monitor.adapter
            devices = self._database.devices(scope)
            self._apply_locations(devices, host, shared)
            return {
                "devices": devices, "adapter": adapter, "adapters": self._monitor.adapters,
                "mode": self._monitor.mode, "error": self._monitor.error, "wifi": self._monitor.wifi,
                "wifi_error": self._monitor.wifi_error, "shared": shared, "host_location": host,
                "location_error": self._monitor.location_error, "settings": {**self._database.settings(),
                    "authorized": bool(self._monitor.authorized_scope)},
                "alerts": self._database.series("security_alerts", scope, 500),
                "history": self._database.series("connection_events", scope, 500),
                "scans": self._database.series("scan_results", scope, 100),
            }

    @boundary
    def control(self, action):
        if action not in ("start", "resume", "pause", "stop", "refresh"):
            raise ValueError("Unknown monitoring action.")
        self._monitor.control(action)

    @boundary
    def save_settings(self, values):
        if not isinstance(values, dict) or set(values) - DEFAULTS.keys():
            raise ValueError("Unknown settings.")
        current = self._database.settings()
        for key, value in values.items():
            if key == "notifications":
                if not isinstance(value, dict) or set(value) != set(DEFAULTS[key]) or any(type(v) is not bool for v in value.values()):
                    raise ValueError("Invalid notification settings.")
            elif key == "adapter":
                if not isinstance(value, str) or len(value) > 10 or (value and not (value.isascii() and value.isdecimal())):
                    raise ValueError("Invalid adapter.")
            elif type(DEFAULTS[key]) is bool:
                if type(value) is not bool:
                    raise ValueError("Expected a true or false setting.")
            else:
                low, high = {
                    "interval": (10, 3600), "rate": (1, 20), "budget": (1, 256), "retention": (1, 3650),
                    "signal_reference": (-100, -10), "signal_exponent": (1, 6),
                }[key]
                if type(value) is not int or not low <= value <= high:
                    raise ValueError(f"{key.replace('_', ' ').capitalize()} must be between {low} and {high}.")
            current[key] = value
        with self._monitor.lock:
            self._database.save(current)
            if not current["consented_sharing"]:
                self._shared_records.clear()
            self._monitor.settings_changed()

    @boundary
    def edit_device(self, device, fields):
        if not isinstance(device, str) or len(device) > 200 or not isinstance(fields, dict):
            raise ValueError("Invalid device request.")
        limits = {"label": 80, "notes": 4000, "group": 80, "icon": 20}
        for key, value in fields.items():
            if key in limits:
                if not isinstance(value, str) or len(value) > limits[key]:
                    raise ValueError(f"Invalid device {key}.")
                if key == "icon" and value not in ("", "computer", "phone", "router", "printer", "iot"):
                    raise ValueError("Select a supported icon.")
            elif key not in ("trusted", "watch") or type(value) is not bool:
                raise ValueError("Invalid device field.")
        with self._monitor.lock:
            if not self._monitor.scope or not device.startswith(self._monitor.scope + "|"):
                raise ValueError("Device belongs to a different network.")
            self._database.update_device(device, fields)

    @boundary
    def host_security_audit(self):
        with self._monitor.lock:
            adapter = self._monitor.adapter
        return host_security.audit(adapter)

    @boundary
    def host_connections(self):
        return host_security.connections()

    @boundary
    def notifications(self, query, offset):
        if not isinstance(query, str) or len(query) > 160 or type(offset) is not int or not 0 <= offset <= 50_000_000:
            raise ValueError("Invalid notification history request.")
        return self._database.notification_page(query.strip(), offset)

    @boundary
    def acknowledge(self, alert):
        if type(alert) is not int or alert < 1:
            raise ValueError("Invalid alert ID.")
        with self._monitor.lock:
            self._database.acknowledge(self._monitor.scope, alert)

    @boundary
    def host_location(self, action):
        if action == "clear":
            with self._monitor.lock:
                self._monitor.host = None
                self._location_generation = getattr(self, "_location_generation", 0) + 1
            return
        if action != "request":
            raise ValueError("Select an explicit location action.")
        with self._monitor.lock:
            generation = getattr(self, "_location_generation", 0) + 1
            self._location_generation = generation
        try:
            from System import Action
            native = self._window.native

            def request_access(callback):
                operation = []
                native.Invoke(Action(lambda: operation.append(callback())))
                return operation[0]

            result = request_host_position(request_access)
        except Exception as exc:
            logging.info("Windows location unavailable: %s", exc)
            raise ValueError("Windows location unavailable. Check Location and desktop app permissions in Windows Settings.") from exc
        with self._monitor.lock:
            if self._location_generation == generation:
                self._monitor.host = result

    def _apply_locations(self, rows, host, shared):
        expiration = datetime.now(timezone.utc) - timedelta(minutes=30)
        self._shared_records = {
            key: value for key, value in self._shared_records.items()
            if datetime.fromisoformat(value["updated"]) >= expiration
        }
        for row in rows:
            row["location"] = best_for(row, host, shared, self._shared_records.get(row["id"]))

    @boundary
    def device_location(self, device, action, payload=""):
        if not isinstance(device, str) or len(device) > 200 or action not in ("import", "clear"):
            raise ValueError("Invalid device location request.")
        with self._monitor.lock:
            if action == "clear":
                self._shared_records.pop(device, None)
                return
            if not self._database.settings()["consented_sharing"]:
                raise ValueError("Enable consented sharing in Settings first.")
            row = next((entry for entry in self._database.devices(self._monitor.scope) if entry["id"] == device), None)
            if not row or row["host"]:
                raise ValueError("Select a discovered remote device.")
            self._shared_records[device] = parse_shared(payload)

    @boundary
    def host_location_permission(self):
        import os
        os.startfile("ms-settings:privacy-location")

    @boundary
    def clear_data(self, inventory, confirmation):
        if type(inventory) is not bool or confirmation != "DELETE":
            raise ValueError("Type DELETE to confirm.")
        with self._monitor.lock:
            self._monitor.mode = "stopped"
            self._monitor.single = False
            self._monitor.cancel.set()
            self._monitor.wake.set()
            self._monitor.host = None
            self._monitor.shared = None
            self._shared_records.clear()
            self._monitor.authorized_scope = None
            self._database.save({**self._database.settings(), "authorized": False})
            self._location_generation = getattr(self, "_location_generation", 0) + 1
            self._database.clear(inventory)

    def _destination(self, extension):
        import webview
        selection = self._window.create_file_dialog(
            webview.FileDialog.SAVE, save_filename=f"network-radar.{extension}",
            file_types=(f"{extension.upper()} files (*.{extension})",),
        )
        return Path(selection[0]) if selection else None

    @boundary
    def download(self, kind, exclude_sensitive):
        if kind not in ("csv", "json", "html", "sqlite") or type(exclude_sensitive) is not bool:
            raise ValueError("Unsupported export request.")
        destination = self._destination(kind)
        if not destination:
            return False
        protected = self._database.path.resolve()
        if destination.resolve().parent == protected.parent:
            raise ValueError("Choose a destination outside the internal data folder.")
        if kind == "sqlite":
            self._database.backup(destination)
        else:
            with self._monitor.lock:
                scope = self._monitor.scope
                report = {
                    "generated": now(), "network": {**(self._monitor.adapter or {}),
                        "wifi": self._monitor.wifi, "public_egress_ip": (self._monitor.shared or {}).get("ip")},
                    "devices": self._database.devices(scope),
                    "alerts": self._database.series("security_alerts", scope, -1),
                    "history": self._database.series("connection_events", scope, -1),
                    "scans": self._database.series("scan_results", scope, -1),
                }
                self._apply_locations(report["devices"], self._monitor.host, self._monitor.shared)
            export(destination, kind, redact(report) if exclude_sensitive else report)
        return True

    @boundary
    def resize(self, width, height):
        if type(width) is not int or type(height) is not int or width < 1 or height < 1:
            raise ValueError("Invalid window size.")
        if not self._fullscreen and not self._maximized:
            self._window.resize(max(780, min(5000, width)), max(560, min(3500, height)))

    @boundary
    def window(self, action):
        if action == "minimize":
            self._window.minimize()
        elif action == "maximize":
            if self._maximized:
                self._window.restore()
            else:
                self._window.maximize()
            self._maximized = not self._maximized
        elif action == "fullscreen":
            self._window.toggle_fullscreen()
            self._fullscreen = not self._fullscreen
        elif action == "close":
            self._window.destroy()
        else:
            raise ValueError("Unknown window action.")
