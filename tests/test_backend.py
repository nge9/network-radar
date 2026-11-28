"""Regression coverage for inventory, defensive evidence, and privacy."""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from config import DEFAULTS
from core.api import API
from core.database import Database, now, scope_for
from core.location_engine import best_for, parse_shared
from core.reports import export, redact, safe_cell
from core.scanner import Scanner
from core.security_engine import inspect
from core.wifi_analyzer import Proximity


ADAPTER = {
    "id": "3", "name": "Ethernet", "ip": "192.168.50.20", "subnet": "192.168.50.0/24",
    "mask": "255.255.255.0", "gateway": "192.168.50.1", "connection": "Ethernet",
    "dns": ["192.168.50.1"], "mac": "04:00:00:00:00:20",
}


def observation(ip="192.168.50.4", mac="04:02:00:00:00:04", live=True):
    return {"ip": ip, "mac": mac, "live": live, "source": "test fixture",
            "host": ip == ADAPTER["ip"], "gateway": ip == ADAPTER["gateway"]}


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.db = Database(Path(self.folder.name) / "inventory.sqlite")
        self.scope = scope_for(ADAPTER)

    def scan(self, *rows, scope=None):
        return self.db.record_scan(scope or self.scope, ADAPTER, rows, {})

    def test_trust_survives_address_change_and_restart(self):
        self.scan(observation())
        device = self.db.devices(self.scope)[0]
        self.db.update_device(device["id"], {"trusted": True, "notes": "Office"})
        self.scan(observation("192.168.50.8"))
        reloaded = Database(self.db.path).devices(self.scope)[0]
        self.assertEqual(reloaded["ip"], "192.168.50.8")
        self.assertEqual(reloaded["notes"], "Office")
        self.assertTrue(reloaded["trusted"])
        self.assertEqual(self.db.series("connection_events", self.scope, 1)[0]["kind"], "ip_changed")

    def test_cache_is_unverified_and_three_misses_mark_offline(self):
        self.scan(observation(live=None))
        self.assertEqual(self.db.devices(self.scope)[0]["status"], "unverified")
        self.assertIsNone(self.db.devices(self.scope)[0]["last_seen"])
        self.scan(observation())
        self.db.update_device(self.db.devices(self.scope)[0]["id"], {"trusted": True})
        self.scan()
        self.scan()
        self.assertEqual(self.db.devices(self.scope)[0]["status"], "online")
        self.assertEqual(self.scan()[0][0], "trusted_offline")
        self.assertEqual(self.db.devices(self.scope)[0]["status"], "offline")

    def test_gateway_change_and_acknowledgment(self):
        self.scan(observation(ADAPTER["gateway"]))
        self.scan(observation(ADAPTER["gateway"], "04:02:00:00:00:05"))
        rows = self.db.series("security_alerts", self.scope, 100)
        alert = next(row for row in rows if row["code"] == "gateway")
        self.assertTrue(alert["active"])
        self.db.acknowledge(self.scope, alert["id"])
        self.assertFalse(next(row for row in self.db.series("security_alerts", self.scope, 100)
                              if row["id"] == alert["id"])["active"])

    def test_scope_and_backup(self):
        self.scan(observation())
        self.scan(observation(), scope="second")
        self.db.update_device(self.db.devices(self.scope)[0]["id"], {"trusted": True})
        self.assertFalse(self.db.devices("second")[0]["trusted"])
        backup = self.db.path.with_name("backup.sqlite")
        self.db.backup(backup)
        self.db.clear(True)
        self.assertEqual(self.db.devices(self.scope), [])
        self.assertEqual(self.db.series("connection_events", self.scope, 100), [])
        self.assertTrue(Database(backup).devices(self.scope)[0]["trusted"])

    def test_notification_history_can_page_and_search(self):
        for index in range(105):
            self.db.record_notification("new", "Device discovered", str(index))
        self.assertTrue(self.db.notification_page("", 0)["next"])
        self.assertEqual(len(self.db.notification_page("", 100)["rows"]), 5)
        self.assertEqual(self.db.notification_page("104", 0)["rows"][0]["message"], "104")

    def test_api_rejects_malformed_bridge_requests(self):
        api = API(self.db, None)
        self.assertFalse(api.save_settings({"budget": True})["ok"])
        self.assertFalse(api.save_settings({"__extra": 2})["ok"])
        self.assertFalse(api.edit_device("id", {"trusted": "true"})["ok"])
        self.assertFalse(api.download("zip", True)["ok"])
        self.assertFalse(api.acknowledge(-1)["ok"])


class DiscoveryTests(unittest.TestCase):
    @patch("core.scanner.name_hint", return_value={})
    @patch("core.scanner.network.ping", return_value=(True, 5))
    @patch("core.scanner.network.neighbors", return_value=[])
    def test_probe_stays_inside_selected_subnet(self, _neighbors, ping, _names):
        adapter = {**ADAPTER, "ip": "192.168.50.6", "subnet": "192.168.50.4/30", "gateway": "192.168.50.1"}
        result = Scanner({}).scan(adapter, {**DEFAULTS, "icmp": True, "budget": 256, "rate": 20}, threading.Event())
        ping.assert_called_once_with("192.168.50.5", "192.168.50.6")
        self.assertEqual(next(row for row in result if row["ip"] == "192.168.50.5")["latency"], 5)

    def test_duplicate_evidence_reports_uncertainty(self):
        rows = [observation(), observation(mac="04:02:00:00:00:05")]
        alerts = inspect(rows, [], None, None, ADAPTER, None, {})
        self.assertEqual(alerts[0]["code"], "duplicate")
        self.assertEqual(len(alerts[0]["evidence"]), 2)

    def test_proximity_needs_multiple_stable_samples(self):
        tracker = Proximity()
        sample = {"bssid": "aa", "rssi": -45}
        self.assertNotIn("proximity_m", tracker.update(dict(sample), -45, 3))
        self.assertNotIn("proximity_m", tracker.update(dict(sample), -45, 3))
        self.assertEqual(tracker.update(dict(sample), -45, 3)["proximity_m"], 1)
        self.assertNotIn("proximity_m", tracker.update({**sample, "bssid": "bb"}, -45, 3))


class PrivacyTests(unittest.TestCase):
    def test_only_host_gets_host_position(self):
        host = {"kind": "Measured host position"}
        shared = {"kind": "Shared estimate"}
        self.assertEqual(best_for({"host": True}, host, shared), host)
        self.assertEqual(best_for({"host": False}, host, shared), shared)
        self.assertIsNone(best_for({"host": False}, host, None))

    def test_consented_record_validation(self):
        payload = {"version": 1, "latitude": 1, "longitude": -2, "accuracy": 15, "measured_at": now()}
        self.assertEqual(parse_shared(json.dumps(payload))["accuracy"], 15)
        for invalid in ({"latitude": 91}, {"longitude": float("nan")}, {"accuracy": True},
                        {"measured_at": "2000-04-01T00:00:00Z"}):
            with self.assertRaises(ValueError):
                parse_shared(json.dumps({**payload, **invalid}))

    def test_report_redaction_and_escaping(self):
        report = {"generated": now(), "network": {"ip": "192.168.0.9"},
                  "devices": [{"label": "<script>test</script>", "category": "Computer",
                               "ip": "192.168.0.2"}], "alerts": [], "history": [], "scans": []}
        self.assertNotIn("192.168", json.dumps(redact(report)))
        self.assertEqual(safe_cell("=1+2"), "'=1+2")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.html"
            export(path, "html", report)
            self.assertNotIn("<script>", path.read_text(encoding="utf-8"))
            self.assertIn("&lt;script&gt;", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
