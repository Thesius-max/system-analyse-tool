"""
Tests für report.py (Terminal-Ausgabe-Layer), Phase 6.5.

Die print_*-Funktionen werden über redirect_stdout ausgeführt und per
Substring geprüft. Ziel sind die kritischen Eigenschaften: Funde werden
sichtbar markiert, Randfälle (leere Listen, None-Werte, ungültiges Diff)
crashen nicht.
"""

import io
import unittest
from contextlib import redirect_stdout

from diff import compute_diff
from report import print_diff, print_human_readable, print_ioc_matches, print_port_scan
from tests.test_collect import collect


def render(fn, *args) -> str:
    out = io.StringIO()
    with redirect_stdout(out):
        fn(*args)
    return out.getvalue()


class HumanReadableTests(unittest.TestCase):
    def test_all_sections_present(self):
        out = render(print_human_readable, collect())
        for title in ("[System]", "[CPU]", "[RAM]", "[Storage]", "[Netzwerk-Interfaces]",
                      "[GPU(s)]", "[Netzwerkverbindungen]", "[Persistenz / Autostart]", "[Prozesse]"):
            self.assertIn(title, out)
        self.assertNotIn("Collector-Fehler", out)

    def test_suspicious_persistence_is_flagged(self):
        snap = collect()
        snap["persistence"]["registry_run"] = [
            {"hive": "HKU", "key_path": "x", "name": "Bad", "command": r"C:\Temp\e.exe",
             "kind": "run", "user": "bob", "sid": "S-1-5-21-1",
             "suspicious": True, "suspicion_level": "high", "suspicious_reason": "Pfad in Temp-Ordner"}
        ]
        out = render(print_human_readable, snap)
        self.assertIn("HKU [bob] run: Bad  [!] (Pfad in Temp-Ordner)", out)
        self.assertIn(r"-> C:\Temp\e.exe", out)

    def test_low_level_is_marked_differently(self):
        snap = collect()
        snap["persistence"]["registry_run"] = [
            {"hive": "HKLM", "key_path": "x", "name": "App", "command": r"C:\ProgramData\a.exe",
             "kind": "run", "user": None, "sid": None,
             "suspicious": False, "suspicion_level": "low", "suspicious_reason": "Pfad in ProgramData"}
        ]
        out = render(print_human_readable, snap)
        self.assertIn("App  [?] (Pfad in ProgramData)", out)

    def test_suspicious_microsoft_task_is_shown(self):
        snap = collect()
        snap["persistence"]["scheduled_tasks"] = [{
            "name": "Fake", "path": "\\Microsoft\\Windows\\", "state": "Ready",
            "execute": r"C:\Temp\x.exe", "arguments": None, "is_microsoft": True,
            "actions": [{"type": "exec", "execute": r"C:\Temp\x.exe", "arguments": None}],
            "suspicious": True, "suspicion_level": "high", "suspicious_reason": "Pfad in Temp-Ordner",
        }]
        out = render(print_human_readable, snap)
        self.assertIn("\\Microsoft\\Windows\\Fake  [!]", out)

    def test_partial_vs_total_errors(self):
        snap = collect()
        snap["persistence"]["errors"] = [
            {"source": "scheduled_tasks", "error": "TimeoutExpired", "msg": "", "category": "scheduled_tasks", "total": True},
            {"source": "startup:X", "error": "PermissionError", "msg": "", "category": "startup_folders", "total": False},
        ]
        out = render(print_human_readable, snap)
        self.assertIn("! Fehlgeschlagen – scheduled_tasks: TimeoutExpired", out)
        self.assertIn("! Unvollständig – 1 Quelle(n) nicht lesbar", out)

    def test_microsoft_tasks_are_hidden(self):
        snap = collect()
        snap["persistence"]["scheduled_tasks"][0]["is_microsoft"] = True
        out = render(print_human_readable, snap)
        self.assertNotIn("Geplante Aufgaben (nicht-Microsoft", out)

    def test_suspicious_process_listed_and_none_values_rendered(self):
        snap = collect()
        snap["processes"]["suspicious"] = [{"pid": 7, "name": None, "exe": r"C:\Temp\x.exe"}]
        snap["processes"]["summary"]["suspicious_count"] = 1
        out = render(print_human_readable, snap)
        self.assertIn("<kein Name>", out)
        self.assertIn(r"C:\Temp\x.exe", out)

    def test_unsupported_persistence(self):
        snap = collect()
        snap["persistence"] = {"supported": False}
        out = render(print_human_readable, snap)
        self.assertIn("Nicht unterstützt", out)


class DiffOutputTests(unittest.TestCase):
    def test_invalid_diff_shows_error(self):
        out = render(print_diff, compute_diff([], collect()))
        self.assertIn("[!] Baseline ist kein System-Snapshot", out)

    def test_no_changes(self):
        out = render(print_diff, compute_diff(collect(), collect()))
        self.assertIn("Keine Veränderungen", out)

    def test_added_and_removed_are_listed(self):
        base, curr = collect(), collect()
        curr["processes"]["all"] = [{"pid": 1, "name": "new.exe", "exe": r"C:\new.exe"}]
        out = render(print_diff, compute_diff(base, curr))
        self.assertIn(r"+ new.exe (C:\new.exe)", out)
        self.assertIn(r"- web.exe (C:\web.exe)", out)

    def test_host_mismatch_warning(self):
        base, curr = collect(), collect()
        curr["os"]["hostname"] = "OTHER"
        out = render(print_diff, compute_diff(base, curr))
        self.assertIn("weicht vom aktuellen Host 'OTHER' ab", out)

    def test_unavailable_categories_listed(self):
        base = collect()
        del base["persistence"]
        out = render(print_diff, compute_diff(base, collect()))
        self.assertIn("Nicht vergleichbar", out)
        self.assertIn("Registry-Autostart", out)


class IocOutputTests(unittest.TestCase):
    def _result(self, matches):
        return {
            "ioc_counts": {"sha256": 0, "md5": 0, "ip": 1, "filename": 1},
            "matches": matches,
            "summary": {"total_matches": len(matches), "files_hashed": 0, "hash_errors": 0},
            "errors": [],
        }

    def test_no_matches(self):
        self.assertIn("Keine IOC-Treffer", render(print_ioc_matches, self._result([])))

    def test_ip_and_filename_matches(self):
        out = render(print_ioc_matches, self._result([
            {"type": "ip", "ioc": "1.2.3.4", "where": "connection",
             "detail": {"pid": 5, "process": "c2.exe", "remote": "1.2.3.4:443", "proto": "TCP"}},
            {"type": "filename", "ioc": "evil.exe", "where": "scheduled_task",
             "detail": {"name": "T", "execute": r"C:\evil.exe"}},
        ]))
        self.assertIn("[!] [ip] 1.2.3.4  Verbindung: c2.exe PID 5 -> 1.2.3.4:443 (TCP)", out)
        self.assertIn(r"[!] [filename] evil.exe  scheduled_task: T (C:\evil.exe)", out)


class PortScanOutputTests(unittest.TestCase):
    def test_open_ports_listed(self):
        out = render(print_port_scan, {
            "host": "h", "resolved_ip": "127.0.0.1", "ports_requested": [22, 80],
            "open_ports": [{"port": 80, "service": None}], "errors": [],
        })
        self.assertIn("Gescannt wurden 2 von 2 Ports", out)
        self.assertIn("80  (unbekannt)", out)

    def test_resolution_failure_does_not_crash(self):
        out = render(print_port_scan, {
            "host": "nix", "resolved_ip": None, "ports_requested": [80],
            "open_ports": [], "errors": [{"port": None, "error": "Name-Auflösung fehlgeschlagen"}],
        })
        self.assertIn("Name-Auflösung fehlgeschlagen", out)


if __name__ == "__main__":
    unittest.main()
