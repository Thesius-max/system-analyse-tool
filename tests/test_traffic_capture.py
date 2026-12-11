"""Tests für traffic_capture: Header-Parser, Flow-Tabelle, Rechte/Plattform."""

import socket
import struct
import unittest
from unittest import mock

import traffic_capture
from traffic_capture import FlowTable, capture_traffic, parse_ipv4_packet


def ipv4(src="192.168.1.20", dst="192.168.1.1", proto=6, payload=b"", ihl=5, frag=0, total=None, options=b""):
    header_len = ihl * 4
    total = total if total is not None else header_len + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 1, frag, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + options + payload


def tcp(sport, dport, payload=b"GEHEIM"):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 2, 1024, 0, 0) + payload


class ParserTests(unittest.TestCase):
    def test_tcp_ports(self):
        p = parse_ipv4_packet(ipv4(payload=tcp(51000, 443)))
        self.assertEqual((p["src"], p["dst"], p["proto_name"], p["sport"], p["dport"]),
                         ("192.168.1.20", "192.168.1.1", "TCP", 51000, 443))
        self.assertNotIn("payload", p)  # nur Header

    def test_udp_and_icmp(self):
        self.assertEqual(parse_ipv4_packet(ipv4(proto=17, payload=struct.pack("!HHHH", 5353, 5353, 8, 0)))["dport"], 5353)
        self.assertEqual(parse_ipv4_packet(ipv4(proto=1, payload=bytes([8, 0, 0, 0])))["icmp_type"], 8)

    def test_options_respect_ihl(self):
        p = parse_ipv4_packet(ipv4(ihl=6, options=b"\x01\x01\x01\x01", payload=tcp(1, 2)))
        self.assertEqual((p["sport"], p["dport"]), (1, 2))

    def test_truncated_and_bogus(self):
        self.assertIsNone(parse_ipv4_packet(b"\x45\x00"))
        self.assertIsNone(parse_ipv4_packet(b"\x60" + b"\x00" * 39))        # IPv6
        self.assertIsNone(parse_ipv4_packet(ipv4(ihl=4)))                   # IHL < 5
        self.assertIsNone(parse_ipv4_packet(ipv4(ihl=15)))                  # IHL > Puffer

    def test_short_l4_has_no_ports(self):
        p = parse_ipv4_packet(ipv4(payload=b"\x01"))
        self.assertIsNone(p["sport"])

    def test_length_clamped_to_buffer(self):
        p = parse_ipv4_packet(ipv4(payload=tcp(1, 2), total=60000))
        self.assertEqual(p["length"], 20 + 26)

    def test_non_first_fragment_has_no_ports(self):
        p = parse_ipv4_packet(ipv4(payload=tcp(1, 2), frag=100))
        self.assertIsNone(p["sport"])
        self.assertEqual(p["proto_name"], "TCP")


class FlowTableTests(unittest.TestCase):
    def test_aggregation_and_limit(self):
        t = FlowTable(max_flows=2)
        for _ in range(3):
            t.add(ipv4(payload=tcp(1000, 80)), 0.0)
        t.add(ipv4(payload=tcp(1001, 80)), 1.0)
        t.add(ipv4(payload=tcp(1002, 80)), 2.0)   # drittes Flow -> verworfen
        t.add(b"kaputt", 3.0)
        self.assertEqual(len(t.flows), 2)
        self.assertEqual((t.packets, t.dropped_flows, t.unparsed), (5, 1, 1))
        biggest = t.as_list()[0]
        self.assertEqual((biggest["sport"], biggest["packets"]), (1000, 3))

    def test_summary_excludes_local_ip_from_peers(self):
        t = FlowTable()
        t.add(ipv4(payload=tcp(1, 2)), 0)
        s = traffic_capture._summarize(t, "192.168.1.20")
        self.assertEqual([p["ip"] for p in s["top_peers"]], ["192.168.1.1"])
        self.assertEqual(s["protocols"], {"TCP": 1})


class EnvironmentTests(unittest.TestCase):
    def test_unsupported_os(self):
        with mock.patch("traffic_capture.platform.system", return_value="Linux"):
            r = capture_traffic(5)
        self.assertFalse(r["supported"])
        self.assertIn("nur unter Windows", r["errors"][0])

    @unittest.skipUnless(hasattr(socket, "SIO_RCVALL"), "nur Windows")
    def test_non_admin_is_structured_error(self):
        err = OSError(10013, "Zugriff verweigert")
        err.winerror = 10013
        with mock.patch("traffic_capture.socket.socket", side_effect=err):
            r = capture_traffic(5, interface_ip="192.168.1.20")
        self.assertIn("Administratorrechte", r["errors"][0])
        self.assertEqual(r["flows"], [])

    @unittest.skipUnless(hasattr(socket, "SIO_RCVALL"), "nur Windows")
    def test_invalid_interface(self):
        self.assertIn("Ungültige", capture_traffic(5, interface_ip="eth0")["errors"][0])
        self.assertIn("IPv4", capture_traffic(5, interface_ip="::1")["errors"][0])

    @unittest.skipUnless(hasattr(socket, "SIO_RCVALL"), "nur Windows")
    def test_capture_loop_and_rcvall_off_on_ctrl_c(self):
        sock = mock.MagicMock()
        packets = [ipv4(payload=tcp(5000, 443)), socket.timeout(), KeyboardInterrupt()]
        sock.recv.side_effect = packets
        with mock.patch("traffic_capture.socket.socket", return_value=sock):
            r = capture_traffic(60, interface_ip="192.168.1.20")
        self.assertTrue(r["aborted"])
        self.assertEqual(r["summary"]["packets"], 1)
        sock.bind.assert_called_once_with(("192.168.1.20", 0))
        self.assertEqual(sock.ioctl.call_args_list[-1].args, (socket.SIO_RCVALL, socket.RCVALL_OFF))
        sock.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
