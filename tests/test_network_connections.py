"""
Tests für collectors.network_connections (Phase 6.5, Abdeckungslücke).

psutil.net_connections und process_iter sind gemockt; geprüft werden die
Aufteilung in listening/established, die PID->Prozess-Zuordnung, das Zählen
von Verbindungen ohne Prozess und der AccessDenied-Pfad.
"""

import socket
import unittest
from collections import namedtuple
from unittest import mock

import psutil

from collectors.network_connections import get_network_connections

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "fd family type laddr raddr status pid")


class _FakeProc:
    def __init__(self, pid, name):
        self.info = {"pid": pid, "name": name, "exe": f"C:\\{name}", "username": "u"}


CONNS = [
    Conn(-1, socket.AF_INET, socket.SOCK_STREAM, Addr("0.0.0.0", 445), (), psutil.CONN_LISTEN, 4),
    Conn(-1, socket.AF_INET6, socket.SOCK_STREAM, Addr("::", 135), (), psutil.CONN_LISTEN, 900),
    Conn(-1, socket.AF_INET, socket.SOCK_STREAM, Addr("10.0.0.2", 50000),
         Addr("1.2.3.4", 443), psutil.CONN_ESTABLISHED, 1234),
    Conn(-1, socket.AF_INET, socket.SOCK_DGRAM, Addr("0.0.0.0", 5353), (), psutil.CONN_NONE, None),
]
PROCS = [_FakeProc(4, "System"), _FakeProc(900, "svchost.exe"), _FakeProc(1234, "beacon.exe")]


def run(conns=CONNS, procs=PROCS, net_side_effect=None):
    with mock.patch("collectors.network_connections.psutil.net_connections",
                    return_value=conns, side_effect=net_side_effect), \
         mock.patch("collectors.network_connections.psutil.process_iter", return_value=procs):
        return get_network_connections()


class NetworkConnectionsTests(unittest.TestCase):
    def test_split_into_listening_and_established(self):
        r = run()
        # nach Port sortiert; UDP ohne Gegenstelle zählt als Listener (Phase 1.9)
        self.assertEqual([c["local_port"] for c in r["listening"]], [135, 445, 5353])
        self.assertEqual([c["remote_address"] for c in r["established"]], ["1.2.3.4"])
        self.assertEqual(r["summary"], {"total": 4, "listening_count": 3,
                                        "established_count": 1, "without_process": 1})

    def test_udp_with_remote_is_not_listening(self):
        conns = [Conn(-1, socket.AF_INET, socket.SOCK_DGRAM, Addr("10.0.0.2", 5000),
                      Addr("8.8.8.8", 53), psutil.CONN_NONE, 1234)]
        self.assertEqual(run(conns=conns)["listening"], [])

    def test_access_denied_error_is_total_for_listening(self):
        err = run(net_side_effect=psutil.AccessDenied())["errors"][0]
        self.assertEqual((err["category"], err["total"]), ("listening", True))

    def test_process_mapping_and_proto_names(self):
        by_port = {c["local_port"]: c for c in run()["all"]}
        self.assertEqual(by_port[50000]["process"], "beacon.exe")
        self.assertEqual(by_port[50000]["remote_port"], 443)
        self.assertEqual(by_port[135]["proto"], "TCP6")
        self.assertEqual(by_port[135]["family"], "IPv6")
        self.assertEqual(by_port[5353]["proto"], "UDP")
        self.assertIsNone(by_port[5353]["process"])
        self.assertIsNone(by_port[445]["remote_address"])

    def test_pid_without_process_entry_counts(self):
        # Prozess zwischen net_connections und process_iter beendet
        r = run(procs=[])
        self.assertEqual(r["summary"]["without_process"], 4)

    def test_access_denied_returns_error_not_crash(self):
        r = run(net_side_effect=psutil.AccessDenied())
        self.assertEqual(r["all"], [])
        self.assertEqual(r["errors"][0]["error"], "AccessDenied")
        self.assertEqual(r["summary"]["total"], 0)


if __name__ == "__main__":
    unittest.main()
