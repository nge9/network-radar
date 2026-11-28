"""Test defensive firewall interpretation and socket display boundaries."""
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import psutil

from core.host_security import audit, connections


class HostSecurityTests(unittest.TestCase):
    @patch("core.host_security.firewall")
    def test_reports_disabled_and_permissive_profiles(self, firewall):
        firewall.return_value = [
            {"name": "Public", "enabled": "True", "inbound": "Allow", "outbound": "Allow"},
            {"name": "Private", "enabled": "False", "inbound": "Block", "outbound": "Allow"},
            {"name": "Domain", "enabled": "True", "inbound": "NotConfigured", "outbound": "Allow"},
        ]
        result = audit({"name": "Ethernet"})
        self.assertEqual(len(result["checks"]), 2)
        self.assertEqual(result["adapter"], "Ethernet")

    @patch("core.host_security.firewall", side_effect=RuntimeError("Unavailable"))
    def test_firewall_failure_has_explicit_state(self, _firewall):
        self.assertEqual(audit(None)["checks"][0]["status"], "Unavailable")

    @patch("core.host_security.psutil.Process", side_effect=psutil.AccessDenied())
    @patch("core.host_security.psutil.net_connections")
    def test_listener_and_ipv6_connection_with_hidden_process(self, net_connections, _process):
        net_connections.return_value = [
            SimpleNamespace(type=socket.SOCK_STREAM, family=socket.AF_INET, pid=12,
                            laddr=SimpleNamespace(ip="0.0.0.0", port=5000), raddr=(),
                            status=psutil.CONN_LISTEN),
            SimpleNamespace(type=socket.SOCK_STREAM, family=socket.AF_INET6, pid=12,
                            laddr=SimpleNamespace(ip="fe80::1", port=5001),
                            raddr=SimpleNamespace(ip="fe80::2%12", port=443),
                            status=psutil.CONN_ESTABLISHED),
        ]
        output = connections()
        self.assertEqual(output["total"], 2)
        self.assertIsNone(output["rows"][0]["remote"])
        self.assertIsNone(output["rows"][0]["process"])
        self.assertEqual(output["rows"][1]["family"], "IPv6")
        self.assertEqual(output["rows"][1]["remote_scope"], "Non-public address")


if __name__ == "__main__":
    unittest.main()
