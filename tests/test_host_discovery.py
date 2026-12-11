"""Tests für host_discovery (Ping-Sweep + ARP) – ohne echten Netzverkehr."""

import ipaddress
import subprocess
import unittest
from unittest import mock

import host_discovery
from host_discovery import discover_hosts, parse_arp_table, ping_host

PING_OK = ("\r\nPing wird ausgeführt für 192.168.1.1 mit 32 Bytes Daten:\r\n"
           "Antwort von 192.168.1.1: Bytes=32 Zeit=3ms TTL=64\r\n")
PING_UNREACHABLE = ("\r\nPing wird ausgeführt für 192.168.1.9 mit 32 Bytes Daten:\r\n"
                    "Antwort von 192.168.1.20: Zielhost nicht erreichbar.\r\n")
PING_TIMEOUT = "\r\nZeitüberschreitung der Anforderung.\r\n"

ARP = """
Schnittstelle: 192.168.1.20 --- 0xb
  Internetadresse       Physische Adresse     Typ
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamisch
  192.168.1.30          aa-bb-cc-dd-ee-1e     dynamisch
  192.168.1.255         ff-ff-ff-ff-ff-ff     statisch
  224.0.0.22            01-00-5e-00-00-16     statisch
  192.168.1.40          aa-bb-cc-dd-ee-28     static
  192.168.1.50          00-00-00-00-00-00     ungültig
  192.168.1.51          00-00-00-00-00-00     invalid
  192.168.1.52          00-00-00-00-00-00     dynamisch

Interface: 172.20.0.1 --- 0x2c
  Internet Address      Physical Address      Type
  172.20.5.5            00-15-5d-00-00-01     dynamic
  10.0.0.99             00-15-5d-00-00-02     dynamic
"""


def _completed(stdout, rc=0):
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr="")


class PingTests(unittest.TestCase):
    def test_reply_with_ttl_is_alive(self):
        with mock.patch("host_discovery.subprocess.run", return_value=_completed(PING_OK)):
            r = ping_host("192.168.1.1")
        self.assertEqual((r["alive"], r["ttl"]), (True, 64))

    def test_unreachable_reply_with_rc0_is_not_alive(self):
        # Windows meldet "Zielhost nicht erreichbar" mit Exitcode 0
        with mock.patch("host_discovery.subprocess.run", return_value=_completed(PING_UNREACHABLE, 0)):
            self.assertFalse(ping_host("192.168.1.9")["alive"])

    def test_timeout_is_not_alive(self):
        with mock.patch("host_discovery.subprocess.run", return_value=_completed(PING_TIMEOUT, 1)):
            self.assertFalse(ping_host("192.168.1.9")["alive"])

    def test_missing_ping_binary(self):
        with mock.patch("host_discovery.subprocess.run", side_effect=FileNotFoundError()):
            r = ping_host("192.168.1.9")
        self.assertEqual((r["alive"], r["error"]), (False, "FileNotFoundError"))

    def test_command_is_list_and_validated(self):
        with mock.patch("host_discovery.subprocess.run", return_value=_completed(PING_OK)) as run:
            ping_host("192.168.1.1", 500)
        args, kwargs = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertNotIn("shell", kwargs)
        self.assertEqual(args[0][-1], "192.168.1.1")
        with self.assertRaises(ValueError):
            host_discovery._ping_command("1.2.3.4 & calc", 500)


class ArpTests(unittest.TestCase):
    def test_parse_german_and_english(self):
        entries = parse_arp_table(ARP)
        by_ip = {e["ip"]: e for e in entries}
        self.assertEqual(by_ip["192.168.1.1"]["mac"], "aa-bb-cc-dd-ee-01")
        self.assertTrue(by_ip["192.168.1.1"]["dynamic"])
        self.assertFalse(by_ip["192.168.1.255"]["dynamic"])
        self.assertFalse(by_ip["192.168.1.40"]["dynamic"])
        self.assertFalse(by_ip["192.168.1.50"]["dynamic"])
        self.assertFalse(by_ip["192.168.1.51"]["dynamic"])
        self.assertTrue(by_ip["172.20.5.5"]["dynamic"])
        self.assertEqual(by_ip["172.20.5.5"]["interface"], "172.20.0.1")

    def test_unicast_neighbor_filter(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        f = host_discovery._is_unicast_neighbor
        self.assertTrue(f(ipaddress.ip_address("192.168.1.30"), "aa-bb-cc-dd-ee-1e", net))
        self.assertFalse(f(ipaddress.ip_address("192.168.1.255"), "ff-ff-ff-ff-ff-ff", net))
        self.assertFalse(f(ipaddress.ip_address("192.168.1.31"), "01-00-5e-00-00-16", net))
        self.assertFalse(f(ipaddress.ip_address("10.0.0.99"), "00-15-5d-00-00-02", net))
        self.assertFalse(f(ipaddress.ip_address("192.168.1.52"), "00-00-00-00-00-00", net))


class GuardTests(unittest.TestCase):
    def test_public_network_refused(self):
        with mock.patch("host_discovery.ping_host") as ping:
            r = discover_hosts("8.8.8.0/24")
        self.assertTrue(r["refused"])
        ping.assert_not_called()

    def test_too_large_network_refused(self):
        with mock.patch("host_discovery.ping_host") as ping:
            r = discover_hosts("10.0.0.0/16")
        self.assertTrue(r["refused"])
        self.assertIn("zu groß", r["errors"][0])
        ping.assert_not_called()

    def test_ipv6_refused(self):
        self.assertTrue(discover_hosts("fd00::/120")["refused"])

    def test_invalid_cidr(self):
        r = discover_hosts("192.168.1.0/99")
        self.assertIn("Ungültiges Netz", r["errors"][0])
        self.assertFalse(r["hosts_scanned"])

    def test_auto_detect_without_route(self):
        with mock.patch("host_discovery._default_route_ip", return_value=None):
            r = discover_hosts(None)
        self.assertIn("Standardroute", r["errors"][0])

    def test_auto_detect_uses_interface_netmask(self):
        with mock.patch("host_discovery._default_route_ip", return_value="192.168.1.20"), \
             mock.patch("host_discovery._interface_for_ip", return_value=("WLAN", "255.255.255.0")):
            t = host_discovery.resolve_target(None)
        self.assertEqual((str(t["network"]), t["interface"]), ("192.168.1.0/24", "WLAN"))


class SweepTests(unittest.TestCase):
    def _fake_ping(self, ip, timeout_ms):
        return {"ip": ip, "alive": ip in ("192.168.1.1", "192.168.1.20"), "ttl": 64, "error": None}

    def test_sweep_merges_icmp_and_arp(self):
        with mock.patch("host_discovery.ping_host", side_effect=self._fake_ping), \
             mock.patch("host_discovery._read_arp_table", return_value=(parse_arp_table(ARP), None)), \
             mock.patch("host_discovery._default_route_ip", return_value="192.168.1.20"), \
             mock.patch("host_discovery._interface_for_ip", return_value=("WLAN", "255.255.255.0")):
            r = discover_hosts(None)
        self.assertEqual(r["hosts_scanned"], 254)
        by_ip = {h["ip"]: h for h in r["hosts"]}
        self.assertEqual(list(by_ip), ["192.168.1.1", "192.168.1.20", "192.168.1.30"])
        self.assertEqual(by_ip["192.168.1.1"]["alive_via"], "icmp")
        self.assertEqual(by_ip["192.168.1.1"]["mac"], "aa-bb-cc-dd-ee-01")
        self.assertEqual(by_ip["192.168.1.30"]["alive_via"], "arp")
        self.assertTrue(by_ip["192.168.1.20"]["is_self"])
        self.assertEqual(r["summary"], {"alive": 3, "icmp": 2, "arp_only": 1})

    def test_ctrl_c_returns_partial_without_arp(self):
        with mock.patch("host_discovery.ping_host", side_effect=self._fake_ping), \
             mock.patch("host_discovery.wait", side_effect=KeyboardInterrupt), \
             mock.patch("host_discovery._read_arp_table") as arp:
            r = discover_hosts("192.168.1.0/24")
        self.assertTrue(r["aborted"])
        arp.assert_not_called()

    def test_slash_32(self):
        with mock.patch("host_discovery.ping_host", side_effect=self._fake_ping), \
             mock.patch("host_discovery._read_arp_table", return_value=([], None)):
            r = discover_hosts("192.168.1.1/32")
        self.assertEqual((r["hosts_scanned"], r["summary"]["alive"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
