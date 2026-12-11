"""Phase 4: Port-Spec-Validierung, Portzustände, Auflösung, Leitplanken, Abbruch."""

import socket
import time
import unittest
from unittest import mock

import port_scan
from port_scan import CLOSED, ERROR, FILTERED, OPEN, PortScanResult, parse_port_spec, scan_ports


def _fake_addrinfo(ip, family=socket.AF_INET):
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 0))]


class PortSpecTests(unittest.TestCase):
    def test_invalid_parts_are_reported(self):
        ports, invalid = parse_port_spec("22,abc,0,70000,1-2-3,-5,80")
        self.assertEqual(ports, [22, 80])
        self.assertEqual(invalid, ["abc", "0", "70000", "1-2-3", "-5"])

    def test_typo_is_reported_not_silently_dropped(self):
        # Plan 4.3: "22,8o" scannte bisher still nur 22
        self.assertEqual(parse_port_spec("22,8o"), ([22], ["8o"]))

    def test_non_ascii_digits_rejected(self):
        # int("٨٠") == 80 – darf trotzdem nicht als Port durchgehen
        self.assertEqual(parse_port_spec("٨٠"), ([], ["٨٠"]))

    def test_huge_range_is_clamped_without_iterating(self):
        ports, invalid = parse_port_spec("65530-999999999")
        self.assertEqual(ports, list(range(65530, 65536)))
        self.assertEqual(invalid, [])

    def test_range_entirely_outside_is_invalid(self):
        self.assertEqual(parse_port_spec("70000-80000"), ([], ["70000-80000"]))

    def test_reversed_range_and_typographic_dash(self):
        self.assertEqual(parse_port_spec("25–22")[0], [22, 23, 24, 25])

    def test_compat_wrapper_returns_list(self):
        self.assertEqual(port_scan._parse_port_spec("22,x"), [22])


class StateTests(unittest.TestCase):
    def _scan_with(self, exc):
        sock = mock.MagicMock()
        sock.__enter__.return_value.connect.side_effect = exc
        with mock.patch("port_scan.socket.socket", return_value=sock):
            return port_scan._scan_single_port("10.0.0.1", 80, 0.1)

    def test_refused_is_closed(self):
        self.assertEqual(self._scan_with(ConnectionRefusedError()).state, CLOSED)

    def test_timeout_is_filtered(self):
        self.assertEqual(self._scan_with(TimeoutError()).state, FILTERED)
        self.assertEqual(self._scan_with(socket.timeout()).state, FILTERED)

    def test_other_oserror_is_error_with_text(self):
        r = self._scan_with(OSError(10065, "Host nicht erreichbar"))
        self.assertEqual(r.state, ERROR)
        self.assertIn("nicht erreichbar", r.error)

    def test_only_real_errors_land_in_errors(self):
        states = {1: OPEN, 2: CLOSED, 3: FILTERED, 4: ERROR}

        def fake(host, port, timeout, family=socket.AF_INET):
            return PortScanResult(port, states[port], "x" if port == 1 else None,
                                  "kaputt" if port == 4 else None)

        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("192.168.1.5")), \
             mock.patch("port_scan._scan_single_port", side_effect=fake):
            r = scan_ports("router", "1-4")
        self.assertEqual(r["counts"], {"open": 1, "closed": 1, "filtered": 1, "error": 1, "not_scanned": 0})
        self.assertEqual(r["errors"], [{"port": 4, "error": "kaputt"}])
        self.assertEqual(r["open_ports"], [{"port": 1, "service": "x"}])


class ResolutionAndGuardTests(unittest.TestCase):
    def test_gaierror(self):
        with mock.patch("port_scan.socket.getaddrinfo", side_effect=socket.gaierror(11001, "x")):
            r = scan_ports("gibt-es-nicht.invalid", "80")
        self.assertIn("Name-Auflösung fehlgeschlagen", r["errors"][0]["error"])
        self.assertIsNone(r["resolved_ip"])

    def test_idna_error(self):
        with mock.patch("port_scan.socket.getaddrinfo", side_effect=UnicodeError("label too long")):
            r = scan_ports("a" * 100 + ".de", "80")
        self.assertIn("Ungültiger Hostname", r["errors"][0]["error"])

    def test_public_target_refused_without_flag(self):
        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("8.8.8.8")), \
             mock.patch("port_scan._scan_single_port") as single:
            r = scan_ports("dns.google", "53")
        self.assertTrue(r["refused"])
        single.assert_not_called()

    def test_public_target_allowed_with_flag(self):
        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("8.8.8.8")), \
             mock.patch("port_scan._scan_single_port", return_value=PortScanResult(53, CLOSED, None)):
            r = scan_ports("dns.google", "53", allow_public=True)
        self.assertFalse(r["refused"])
        self.assertEqual(r["counts"]["closed"], 1)

    def test_private_loopback_link_local_allowed(self):
        for ip in ("10.1.2.3", "192.168.178.1", "172.16.0.1", "127.0.0.1", "::1", "169.254.1.1", "fd00::1"):
            self.assertTrue(port_scan.is_allowed_target(ip), ip)
        self.assertFalse(port_scan.is_allowed_target("1.1.1.1"))

    def test_ipv6_scope_is_stripped(self):
        with mock.patch("port_scan.socket.getaddrinfo",
                        return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%12", 0, 0, 12))]):
            ip, family, err = port_scan._resolve("fe80::1%12")
        self.assertEqual((ip, family, err), ("fe80::1", socket.AF_INET6, None))

    def test_timeout_and_workers_are_clamped(self):
        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("127.0.0.1")), \
             mock.patch("port_scan._scan_single_port", return_value=PortScanResult(1, CLOSED, None)):
            r = scan_ports("127.0.0.1", "1-3", timeout=999, max_workers=10_000)
        self.assertEqual(r["timeout"], 10.0)
        self.assertEqual(r["workers"], 3)


class AbortTests(unittest.TestCase):
    def test_ctrl_c_returns_partial_result(self):
        calls = {"n": 0}
        real_wait = port_scan.wait

        def wait_then_interrupt(*a, **kw):
            calls["n"] += 1
            if calls["n"] > 1:
                raise KeyboardInterrupt
            return real_wait(*a, **kw)

        def slow_closed(host, port, timeout, family=socket.AF_INET):
            time.sleep(0.005)  # sonst ist alles erledigt, bevor wait() greift
            return PortScanResult(port, CLOSED, None)

        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("127.0.0.1")), \
             mock.patch("port_scan._scan_single_port", side_effect=slow_closed), \
             mock.patch("port_scan.wait", side_effect=wait_then_interrupt):
            r = scan_ports("127.0.0.1", "1-5000", max_workers=1)
        self.assertTrue(r["aborted"])
        self.assertGreater(r["counts"]["not_scanned"], 0)
        self.assertEqual(sum(r["counts"].values()), 5000)


class OutputTests(unittest.TestCase):
    def _out(self, result):
        import contextlib
        import io
        from report import print_port_scan
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_port_scan(result)
        return buf.getvalue()

    def test_resolution_failure_does_not_claim_no_open_ports(self):
        with mock.patch("port_scan.socket.getaddrinfo", side_effect=socket.gaierror(11001, "x")):
            out = self._out(scan_ports("nix.invalid", "80"))
        self.assertIn("Kein Scan durchgeführt", out)
        self.assertNotIn("Keine offenen Ports", out)

    def test_refused_and_invalid_parts_shown(self):
        with mock.patch("port_scan.socket.getaddrinfo", return_value=_fake_addrinfo("8.8.8.8")):
            out = self._out(scan_ports("x", "53,abc"))
        self.assertIn("--allow-public", out)
        self.assertIn("Ungültige Port-Angaben ignoriert: abc", out)


if __name__ == "__main__":
    unittest.main()
