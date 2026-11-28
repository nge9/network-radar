"""Single-owner background scanner with interruptible scheduling."""
import logging
import threading
import time

from . import geolocation, network
from .database import scope_for
from .wifi_analyzer import Proximity, access_point


class Monitor:
    def __init__(self, database, scanner, notifications):
        self.database = database
        self.scanner = scanner
        self.notifications = notifications
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.cancel = threading.Event()
        self.closed = threading.Event()
        self.mode = "stopped"
        self.single = False
        self.authorized_scope = None
        self.adapters = []
        self.adapter = None
        self.scope = ""
        self.wifi = {}
        self.shared = None
        self.host = None
        self.error = None
        self.location_error = None
        self.wifi_error = None
        self.proximity = Proximity()
        self.share_checked = float("-inf")
        self.last_purge = float("-inf")
        self.thread = threading.Thread(target=self.run, name="network-monitor", daemon=True)
        self.thread.start()

    def control(self, action):
        modes = {"start": "running", "resume": "running", "pause": "paused", "stop": "stopped"}
        with self.lock:
            if action in ("start", "resume", "refresh") and not (self.scope and self.authorized_scope == self.scope):
                raise ValueError("Confirm authorization for the selected network in Settings first.")
            if action in modes:
                self.mode = modes[action]
            if action == "refresh":
                self.single = True
            elif action in ("stop", "pause"):
                self.single = False
            self.cancel.set()
            self.wake.set()

    def settings_changed(self):
        settings = self.database.settings()
        with self.lock:
            selected = settings["adapter"]
            approved = next((item for item in self.adapters if item["id"] == selected), None) if selected else (
                self.adapters[0] if self.adapters else None
            )
            self.authorized_scope = scope_for(approved) if approved and settings["authorized"] else None
            if not self.authorized_scope:
                self.mode = "stopped"
                self.single = False
            if not settings["internet_location"]:
                self.shared = None
                self.location_error = None
                self.share_checked = float("-inf")
            self.cancel.set()
            self.wake.set()

    def run(self):
        interval = 0
        while not self.closed.is_set():
            self.wake.wait(interval)
            with self.lock:
                self.wake.clear()
                self.cancel.clear()
                scanning = self.mode == "running" or self.single
                self.single = False
            if self.closed.is_set():
                break
            try:
                settings = self.database.settings()
                interval = settings["interval"] if scanning else 20
                adapters = network.interfaces()
                selected = settings["adapter"]
                adapter = next((item for item in adapters if item["id"] == selected), None) if selected else (
                    adapters[0] if adapters else None
                )
                with self.lock:
                    self.adapters = adapters
                    self.adapter = adapter
                    self.scope = scope_for(adapter) if adapter else ""
                    if self.authorized_scope and self.scope != self.authorized_scope:
                        self.authorized_scope = None
                        self.mode = "stopped"
                        self.wifi = {}
                        self.shared = None
                        self.share_checked = float("-inf")
                    approved = self.authorized_scope == self.scope and bool(self.scope)
                if not approved or not scanning or not settings["authorized"] or self.cancel.is_set():
                    self.scanner.shutdown()
                    continue
                self.update_wifi(adapter, settings)
                scope = scope_for(adapter)
                observations = self.scanner.scan(adapter, settings, self.cancel)
                if self.cancel.is_set():
                    continue
                with self.lock:
                    if self.cancel.is_set():
                        continue
                    messages = self.database.record_scan(scope, adapter, observations, network.counters(adapter))
                    self.notifications.send(settings, messages)
                if time.monotonic() - self.last_purge >= 3600:
                    self.database.purge(settings["retention"])
                    self.last_purge = time.monotonic()
                if settings["internet_location"] and time.monotonic() - self.share_checked > 900:
                    self.update_shared()
                if not self.mode == "running":
                    self.scanner.shutdown()
                with self.lock:
                    self.error = None
            except Exception as exc:
                logging.exception("Network monitoring iteration failed")
                with self.lock:
                    changed = self.error != str(exc)
                    self.error = str(exc)
                    if scanning and changed and self.authorized_scope and not self.cancel.is_set():
                        try:
                            self.notifications.send(self.database.settings(), [("error", "Monitoring error", str(exc))])
                        except Exception:
                            logging.exception("Could not save monitoring notification")
                interval = max(interval, 10)
        self.scanner.shutdown()

    def update_wifi(self, adapter, settings):
        point, error = {}, None
        if adapter.get("guid") and adapter["connection"] == "Wi-Fi":
            try:
                point = access_point(adapter["guid"])
            except (OSError, ValueError) as exc:
                error = str(exc)
        with self.lock:
            self.wifi = self.proximity.update(point, settings["signal_reference"], settings["signal_exponent"])
            self.wifi_error = error

    def update_shared(self):
        value, error = None, None
        try:
            value = geolocation.approximate()
        except Exception as exc:
            error = str(exc)
            logging.info("IP geolocation unavailable: %s", error)
        with self.lock:
            if not self.cancel.is_set() and self.authorized_scope and self.database.settings()["internet_location"]:
                self.shared = value
                self.location_error = error
                self.share_checked = time.monotonic()

    def close(self):
        with self.lock:
            self.closed.set()
            self.cancel.set()
            self.wake.set()
        self.thread.join(timeout=18)
