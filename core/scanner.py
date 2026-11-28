"""Collect local observations with bounded, explicitly enabled discovery."""
import ipaddress
import logging
import re
import threading
from subprocess import TimeoutExpired

from . import network
from .device_identifier import CATEGORIES, identify


class Multicast:
    def __init__(self):
        self.lock = threading.Lock()
        self.cache = {}
        self.zeroconf = None
        self.browser = None

    def start(self, ip):
        from zeroconf import IPVersion, ServiceBrowser, Zeroconf
        self.clear()
        self.zeroconf = Zeroconf(interfaces=[ip], ip_version=IPVersion.V4Only)
        try:
            self.browser = ServiceBrowser(self.zeroconf, list(CATEGORIES), listener=self)
        except Exception:
            self.clear()
            raise

    def add_service(self, zeroconf, service_type, name):
        info = zeroconf.get_service_info(service_type, name, timeout=800)
        if info:
            with self.lock:
                self.cache[(service_type, name)] = {
                    ip: {"hostname": (info.server or "").rstrip(".") or None,
                         "category": CATEGORIES[service_type], "service": service_type}
                    for ip in info.parsed_addresses()
                }

    update_service = add_service

    def remove_service(self, zeroconf, service_type, name):
        with self.lock:
            self.cache.pop((service_type, name), None)

    def entries(self, subnet):
        with self.lock:
            return {
                ip: value for group in self.cache.values() for ip, value in group.items()
                if ipaddress.ip_address(ip) in subnet
            }

    def clear(self):
        if self.browser:
            self.browser.cancel()
            self.browser = None
        if self.zeroconf:
            self.zeroconf.close()
            self.zeroconf = None
        with self.lock:
            self.cache.clear()


def name_hint(row):
    address = str(ipaddress.IPv4Address(row["ip"]))
    try:
        reverse = ipaddress.IPv4Address(address).reverse_pointer
        script = (
            f"Resolve-DnsName -Name '{reverse}' -Type PTR -DnsOnly -QuickTimeout "
            "-ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty NameHost"
        )
        try:
            response = network.run_windows("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, timeout=3)
            hostname = response.stdout.strip().rstrip(".")
            if response.returncode == 0 and re.fullmatch(r"[\w.-]{1,253}", hostname):
                return {"hostname": hostname, "hostname_source": "Reverse DNS"}
        except TimeoutExpired:
            logging.debug("Reverse DNS timed out for %s", address)
        response = network.run_windows("nbtstat.exe", "-A", address, timeout=2)
        match = re.search(r"^\s*([\w.-]+)\s+<00>\s+UNIQUE\b", response.stdout, re.M | re.I)
        if match:
            return {"hostname": match.group(1), "hostname_source": "NetBIOS node status"}
    except (OSError, TimeoutExpired) as exc:
        logging.debug("Name resolution unavailable for %s: %s", address, exc)
    except Exception:
        logging.debug("Name resolution unavailable for %s", address, exc_info=True)
    return {}


class Scanner:
    def __init__(self, oui):
        self.oui = oui
        self.offset = 0
        self.multicast = Multicast()
        self.multicast_ip = None

    def shutdown(self):
        self.multicast.clear()
        self.multicast_ip = None

    def scan(self, adapter, settings, cancel):
        subnet = ipaddress.ip_network(adapter["subnet"])
        if settings["mdns"] and self.multicast_ip != adapter["ip"]:
            self.multicast.start(adapter["ip"])
            self.multicast_ip = adapter["ip"]
        elif not settings["mdns"] and self.multicast_ip:
            self.shutdown()

        initial = network.neighbors(adapter)
        results = {}
        if settings["icmp"]:
            first = int(subnet.network_address) + (subnet.prefixlen < 31)
            count = subnet.num_addresses - (2 if subnet.prefixlen < 31 else 0)
            window = min(count, settings["budget"])
            addresses = [
                str(ipaddress.IPv4Address(first + (self.offset + i) % count)) for i in range(window)
            ]
            self.offset = (self.offset + window) % count
            candidates = dict.fromkeys([adapter["gateway"], *addresses])
            hints = 0
            for address in candidates:
                if cancel.is_set():
                    break
                if not address or address == adapter["ip"] or ipaddress.ip_address(address) not in subnet:
                    continue
                if cancel.wait(1 / settings["rate"]):
                    break
                try:
                    online, latency = network.ping(address, adapter["ip"])
                except Exception:
                    logging.debug("ICMP observation failed for %s", address, exc_info=True)
                    continue
                results[address] = {"live": bool(online), "latency": latency, "source": "ICMP"}
                if online and hints < 2:
                    results[address].update(name_hint({"ip": address}))
                    hints += 1

        current = network.neighbors(adapter) if results and not cancel.is_set() else initial
        rows = {(row["ip"], row["mac"]): row for row in current}
        current_by_ip = {row["ip"]: row["mac"] for row in current}
        for row in initial:
            if row["ip"] in current_by_ip and row["mac"] != current_by_ip[row["ip"]]:
                rows[(row["ip"], row["mac"])] = {**row, "live": None, "source": "Earlier ARP cache snapshot"}
        services = self.multicast.entries(subnet)
        for address in set(results) | set(services) | {adapter["ip"], adapter["gateway"]}:
            if not address:
                continue
            matches = [key for key in rows if key[0] == address]
            if address == adapter["ip"]:
                for key in matches:
                    rows.pop(key)
                rows[(address, adapter["mac"])] = {
                    "ip": address, "mac": adapter["mac"], "live": True, "source": "Local interface",
                }
                continue
            if not matches and (address == adapter["gateway"] or results.get(address, {}).get("live") or address in services):
                matches = [(address, None)]
                rows[matches[0]] = {"ip": address, "mac": None, "live": None,
                                    "source": "mDNS cache" if address in services else "Default route"}
            for key in matches:
                observation = results.get(address, {})
                if rows[key]["source"] != "Earlier ARP cache snapshot" and (
                    observation.get("live") or observation and rows[key]["live"] is not True
                ):
                    rows[key].update(observation)
        output = []
        for row in rows.values():
            row.update(identify(row, adapter, services, self.oui))
            output.append(row)
        return output
