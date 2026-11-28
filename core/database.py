"""Transactional per-user SQLite inventory and audit history."""
import hashlib
import ipaddress
import json
import sqlite3
import statistics
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone

from config import DEFAULTS
from .security_engine import inspect


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def json_value(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


class Database:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.open() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY, scope TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS trusted_devices (id TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS device_identities (
                    id TEXT PRIMARY KEY, data TEXT NOT NULL, ts TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS connection_events (
                    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, ts TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, ts TEXT NOT NULL,
                    fingerprint TEXT NOT NULL, active INTEGER NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS authorized_locations (
                    id TEXT PRIMARY KEY, ts TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, ts TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS application_settings (key TEXT PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS notification_history (
                    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, data TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS devices_scope ON devices(scope);
                CREATE INDEX IF NOT EXISTS events_scope_time ON connection_events(scope, ts);
                CREATE INDEX IF NOT EXISTS alerts_scope_time ON security_alerts(scope, ts);
                CREATE INDEX IF NOT EXISTS scans_scope_time ON scan_results(scope, ts);
            """)

    @contextmanager
    def open(self):
        with self.lock:
            db = sqlite3.connect(self.path, timeout=8)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA secure_delete = ON")
            try:
                with db:
                    yield db
            finally:
                db.close()

    def settings(self):
        with self.open() as db:
            row = db.execute("SELECT data FROM application_settings WHERE key='settings'").fetchone()
        saved = json.loads(row[0]) if row else {}
        return {**DEFAULTS, **saved, "notifications": {**DEFAULTS["notifications"], **saved.get("notifications", {})}}

    def save(self, settings):
        with self.open() as db:
            db.execute("REPLACE INTO application_settings VALUES ('settings', ?)", (json_value(settings),))

    def devices(self, scope, db=None):
        if db is None:
            with self.open() as connection:
                return self.devices(scope, connection)
        return [
            {**json.loads(row["data"]), "trusted": bool(row["trusted"])}
            for row in db.execute(
                "SELECT d.data, t.id IS NOT NULL AS trusted FROM devices d "
                "LEFT JOIN trusted_devices t ON t.id=d.id WHERE d.scope=? ORDER BY d.id", (scope,)
            )
        ]

    def update_device(self, device, fields):
        with self.open() as db:
            row = db.execute("SELECT data FROM devices WHERE id=?", (device,)).fetchone()
            if row is None:
                raise ValueError("Device no longer exists.")
            data = json.loads(row[0])
            data.update({key: value for key, value in fields.items() if key != "trusted"})
            db.execute("UPDATE devices SET data=? WHERE id=?", (json_value(data), device))
            if fields.get("trusted") is True:
                db.execute("INSERT OR IGNORE INTO trusted_devices VALUES (?)", (device,))
            elif fields.get("trusted") is False:
                db.execute("DELETE FROM trusted_devices WHERE id=?", (device,))

    def series(self, table, scope, limit):
        queries = {
            "connection_events": "SELECT id,ts,data FROM connection_events WHERE scope=? ORDER BY id DESC LIMIT ?",
            "security_alerts": "SELECT id,ts,data,active FROM security_alerts WHERE scope=? ORDER BY id DESC LIMIT ?",
            "scan_results": "SELECT id,ts,data FROM scan_results WHERE scope=? ORDER BY id DESC LIMIT ?",
            "notification_history": "SELECT id,ts,data FROM notification_history WHERE ? IS NOT NULL ORDER BY id DESC LIMIT ?",
        }
        with self.open() as db:
            return [
                {**json.loads(row["data"]), "id": row["id"], "ts": row["ts"],
                 **({"active": bool(row["active"])} if "active" in row.keys() else {})}
                for row in db.execute(queries[table], (scope, limit))
            ]

    def notification_page(self, query, offset):
        with self.open() as db:
            rows = list(db.execute(
                "SELECT id, ts, data FROM notification_history "
                "WHERE instr(lower(data || ' ' || ts), lower(?)) > 0 OR ? = '' "
                "ORDER BY id DESC LIMIT 101 OFFSET ?", (query, query, offset)
            ))
        return {"rows": [{**json.loads(row["data"]), "id": row["id"], "ts": row["ts"]} for row in rows[:100]],
                "next": len(rows) > 100}

    def record_notification(self, kind, title, message):
        with self.open() as db:
            db.execute("INSERT INTO notification_history(ts,data) VALUES (?,?)",
                       (now(), json_value(dict(kind=kind, title=title, message=message))))

    def acknowledge(self, scope, alert_id):
        with self.open() as db:
            db.execute("UPDATE security_alerts SET active=0 WHERE scope=? AND id=?", (scope, alert_id))

    def purge(self, days):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.open() as db:
            for table in ("connection_events", "security_alerts", "scan_results", "notification_history", "authorized_locations"):
                db.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))

    def clear(self, all_data):
        with self.open() as db:
            for table in ("connection_events", "security_alerts", "scan_results", "notification_history", "authorized_locations"):
                db.execute(f"DELETE FROM {table}")
            if all_data:
                for table in ("devices", "trusted_devices", "device_identities"):
                    db.execute(f"DELETE FROM {table}")
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def backup(self, destination):
        if destination.resolve() == self.path.resolve():
            raise ValueError("Choose a different destination.")
        with self.open() as source, closing(sqlite3.connect(destination)) as target:
            source.backup(target)

    def record_scan(self, scope, adapter, observations, counters):
        timestamp = now()
        outgoing = []
        def event(kind, device, detail):
            db.execute("INSERT INTO connection_events(scope,ts,data) VALUES (?,?,?)",
                       (scope, timestamp, json_value(dict(kind=kind, device=device["id"],
                           ip=device["ip"], label=device.get("label") or device.get("hostname"), detail=detail))))

        with self.open() as db:
            old = {d["id"]: d for d in self.devices(scope, db)}
            previous_scan = db.execute("SELECT data FROM scan_results WHERE scope=? ORDER BY id DESC LIMIT 1", (scope,)).fetchone()
            previous_scan = json.loads(previous_scan[0]) if previous_scan else {}
            seen = set()
            for source in observations:
                row = dict(source)
                identity = f'{scope}|{row.get("mac") or row["ip"]}'
                if identity in seen:
                    continue
                seen.add(identity)
                previous = old.get(identity, {})
                live = row.pop("live", None)
                merged = {**previous, **row, "id": identity, "first_seen": previous.get("first_seen", timestamp)}
                if not row.get("hostname") and previous.get("hostname"):
                    merged.update(hostname=previous["hostname"], hostname_source=previous.get("hostname_source"))
                prior_status = previous.get("status")
                if live:
                    status, misses = "online", 0
                else:
                    misses = previous.get("misses", 0) + (live is False or row.get("neighbor_state") not in ("Reachable", "Permanent"))
                    status = "offline" if prior_status == "offline" or (previous.get("last_seen") and misses >= 3) else (
                        "online" if prior_status == "online" else "unverified"
                    )
                merged.update(status=status, misses=misses, last_seen=timestamp if live else previous.get("last_seen"),
                              last_observed=timestamp)
                if not previous:
                    event("discovered", merged, row["source"])
                    outgoing.append(("new", "Device discovered", row["ip"]))
                if status != prior_status and status in ("online", "offline"):
                    event(status, merged, row["source"])
                    if status == "online" and not merged.get("trusted") and not row["host"]:
                        outgoing.append(("unknown", "Untrusted device responded", row["ip"]))
                        warning = dict(
                            code="unknown", severity="low", title="Untrusted device responded", device=row["ip"],
                            evidence={"ip": row["ip"], "mac": row.get("mac"), "source": row["source"]},
                            explanation="Network Radar recorded a response from an identity without trusted status.",
                            action="Compare DHCP leases and your inventory. Mark it trusted after confirming ownership.",
                        )
                        db.execute("INSERT INTO security_alerts(scope,ts,fingerprint,active,data) VALUES (?,?,?,1,?)",
                                   (scope,timestamp,identity,json_value(warning)))
                    if status == "offline" and merged.get("trusted"):
                        outgoing.append(("trusted_offline", "Trusted device no longer responding", row["ip"]))
                if previous and previous["ip"] != row["ip"]:
                    event("ip_changed", merged, f'{previous["ip"]} → {row["ip"]}')
                db.execute("REPLACE INTO devices VALUES (?,?,?)", (identity, scope, json_value(merged)))
                keys = ("ip", "mac", "hostname", "manufacturer", "category", "confidence", "source")
                identity_data = {key: merged.get(key) for key in keys}
                db.execute("REPLACE INTO device_identities VALUES (?,?,?)", (identity, json_value(identity_data), timestamp))

            for identity, row in old.items():
                if identity in seen:
                    continue
                row["misses"] = row.get("misses", 0) + 1
                if row["status"] == "online" and row["misses"] >= 3:
                    row["status"] = "offline"
                    event("offline", row, "Three scans without recent reachability evidence")
                    if row["trusted"]:
                        outgoing.append(("trusted_offline", "Trusted device no longer responding", row["ip"]))
                db.execute("UPDATE devices SET data=? WHERE id=?", (json_value(row), identity))

            devices = self.devices(scope, db)
            config = {key: adapter.get(key) for key in ("ip", "mask", "gateway", "dns", "connection")}
            gateway = next((row["mac"] for row in observations if row["gateway"] and row.get("mac")), None)
            cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(timespec="seconds")
            flap_counts = {}
            for item in db.execute("SELECT data FROM connection_events WHERE scope=? AND ts>=?", (scope, cutoff)):
                entry = json.loads(item[0])
                if entry["kind"] in ("online", "offline"):
                    flap_counts[entry["ip"]] = flap_counts.get(entry["ip"], 0) + 1
            recent_addresses = previous_scan.get("address_bindings", {})
            old_rows = [{"ip": address, "mac": mac} for address, mac in recent_addresses.items()]
            warnings = inspect(observations, old_rows, gateway, previous_scan.get("gateway_mac"),
                               config, previous_scan.get("configuration"), flap_counts)
            if previous_scan.get("counters"):
                rate_alert = self.traffic_alert(db, scope, timestamp, counters, previous_scan["counters"])
                if rate_alert:
                    warnings.append(rate_alert)
            for alert in warnings:
                fingerprint = json_value([alert["title"], alert["device"], alert["evidence"]])
                duplicate = db.execute("SELECT id FROM security_alerts WHERE scope=? AND fingerprint=? AND ts>=?",
                                       (scope, fingerprint, cutoff)).fetchone()
                if not duplicate:
                    db.execute("INSERT INTO security_alerts(scope,ts,fingerprint,active,data) VALUES (?,?,?,1,?)",
                               (scope, timestamp, fingerprint, json_value(alert)))
                    outgoing.append((alert["code"], alert["title"], alert["device"] or ""))

            latencies = [row["latency"] for row in observations if row.get("latency") is not None]
            summary = dict(
                configuration=config, gateway_mac=gateway or previous_scan.get("gateway_mac"),
                address_bindings={row["ip"]: row["mac"] for row in reversed(observations) if row.get("mac")},
                gateway_status=next(("Responsive" for row in observations if row["gateway"] and row.get("live")), "Unverified")
                    if adapter["gateway"] else "No default route",
                online=sum(row["status"] == "online" for row in devices),
                offline=sum(row["status"] == "offline" for row in devices),
                total=len(devices), counters=counters, observed=len(observations),
                latency=round(sum(latencies) / len(latencies), 2) if latencies else None,
            )
            db.execute("INSERT INTO scan_results(scope,ts,data) VALUES (?,?,?)",
                       (scope, timestamp, json_value(summary)))
        return outgoing

    @staticmethod
    def traffic_alert(db, scope, timestamp, current, prior):
        """Compare host-adapter traffic with its rolling scan baseline."""
        history = list(db.execute(
            "SELECT ts,data FROM scan_results WHERE scope=? ORDER BY id DESC LIMIT 12", (scope,)
        ))
        if len(history) < 6:
            return None
        keys = ("bytes_recv", "bytes_sent")
        def rate(new, old, seconds):
            if seconds <= 0 or any(key not in new or key not in old or new[key] < old[key] for key in keys):
                return None
            return sum(new[key] - old[key] for key in keys) / seconds

        baseline = []
        for newer, older in zip(history, history[1:]):
            seconds = (datetime.fromisoformat(newer["ts"]) - datetime.fromisoformat(older["ts"])).total_seconds()
            value = rate(json.loads(newer["data"])["counters"], json.loads(older["data"])["counters"], seconds)
            if value is not None:
                baseline.append(value)
        if len(baseline) < 5:
            return None
        typical = statistics.median(baseline)
        seconds = (datetime.fromisoformat(timestamp) - datetime.fromisoformat(history[0]["ts"])).total_seconds()
        value = rate(current, prior, seconds)
        if value is not None and value >= max(1_000_000, typical * 8):
            return dict(code="security", severity="low", title="Host adapter traffic above baseline", device=None,
                        evidence={"bytes_per_second": round(value), "baseline_bytes_per_second": round(typical)},
                        explanation="The selected PC adapter recorded a traffic burst. Backups, downloads or updates can cause this.",
                        action="Check expected transfers and review per-process traffic in Windows Resource Monitor.")
        return None


def scope_for(adapter):
    # Adapter MAC distinguishes interfaces when Windows reuses an index.
    profile = hashlib.sha256(adapter.get("profile", "").encode()).hexdigest()[:16]
    return f'{adapter.get("mac") or adapter["id"]}/{ipaddress.ip_network(adapter["subnet"])}/{profile}'
