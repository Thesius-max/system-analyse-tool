"""
Tests für report_export.py (Severity-Logik, Format-Wahl, HTML-Escaping,
optionale Abschnitte).

Stdlib-unittest. Render-Output wird über Substring-Checks geprüft – kein
Anspruch auf vollständige Format-Validierung, sondern auf die kritischen
Eigenschaften (Severity, Escaping, korrekte Sektionen je Eingabe).
"""

import os
import tempfile
import unittest

from report_export import (
    SEV_HIGH,
    SEV_INFO,
    SEV_WARN,
    build_report,
    render_html,
    render_markdown,
    write_report,
)


def make_snapshot(susp_persist=0, susp_proc=0, hostname="HOST1"):
    return {
        "os": {"hostname": hostname, "os": "Windows", "os_release": "11", "architecture": "AMD64"},
        "cpu": {"name": "TestCPU", "physical_cores": 4, "logical_cores": 8},
        "memory": {"total_bytes": 16 * 1024**3, "used_bytes": 8 * 1024**3, "percent_used": 50.0},
        "disk": {"mount_point": "C:\\", "total_bytes": 512 * 1024**3, "used_bytes": 100 * 1024**3, "percent_used": 20.0},
        "network": [{"name": "eth0", "mac": "00-11-22", "ipv4": "192.168.0.2"}],
        "network_connections": {
            "summary": {"total": 1, "listening_count": 1, "established_count": 0, "without_process": 0},
            "listening": [{"proto": "TCP", "local_address": "0.0.0.0", "local_port": 135, "process": "svchost.exe", "pid": 4}],
        },
        "persistence": {
            "supported": True,
            "summary": {
                "registry_run_count": 1, "startup_items_count": 0,
                "scheduled_tasks_count": 0, "autostart_services_count": 0,
                "suspicious_count": susp_persist,
            },
            "registry_run": ([{"hive": "HKCU", "name": "Bad", "command": r"C:\Temp\evil.exe", "suspicious": True}] if susp_persist else []),
            "startup_folders": [], "scheduled_tasks": [], "services": [],
        },
        "processes": {
            "summary": {"total_processes": 100, "suspicious_count": susp_proc, "unknown_count": 0},
            "suspicious": ([{"pid": 999, "name": "evil.exe", "exe": r"C:\Temp\evil.exe"}] if susp_proc else []),
        },
    }


def section(report, title):
    """Sektion per Titel statt per Position (Reihenfolge ist kein Vertrag)."""
    matches = [s for s in report.sections if s.title == title]
    if len(matches) != 1:
        raise AssertionError(f"Sektion {title!r} {len(matches)}x gefunden")
    return matches[0]


class SeverityTests(unittest.TestCase):
    def test_clean_snapshot_is_info(self):
        report = build_report(make_snapshot())
        self.assertEqual(section(report, "Findings").severity, SEV_INFO)

    def test_suspicious_persistence_is_warn(self):
        report = build_report(make_snapshot(susp_persist=1))
        self.assertEqual(section(report, "Findings").severity, SEV_WARN)

    def test_suspicious_process_is_warn(self):
        report = build_report(make_snapshot(susp_proc=1))
        self.assertEqual(section(report, "Findings").severity, SEV_WARN)

    def test_ioc_hit_is_high(self):
        ioc = {"summary": {"total_matches": 1, "files_hashed": 1}, "ioc_counts": {"sha256": 1, "md5": 0, "ip": 0, "filename": 0}, "matches": []}
        report = build_report(make_snapshot(), ioc_result=ioc)
        self.assertEqual(section(report, "Findings").severity, SEV_HIGH)


class SectionPresenceTests(unittest.TestCase):
    def test_ioc_section_only_when_result_given(self):
        titles = [s.title for s in build_report(make_snapshot()).sections]
        self.assertNotIn("IOC-Abgleich", titles)

        ioc = {"summary": {"total_matches": 0, "files_hashed": 0}, "ioc_counts": {"sha256": 0, "md5": 0, "ip": 0, "filename": 0}, "matches": []}
        titles_with = [s.title for s in build_report(make_snapshot(), ioc_result=ioc).sections]
        self.assertIn("IOC-Abgleich", titles_with)

    def test_diff_section_only_when_valid(self):
        invalid = {"valid": False, "error": "x"}
        titles = [s.title for s in build_report(make_snapshot(), diff_result=invalid).sections]
        self.assertNotIn("Snapshot-Diff", titles)

    def test_diff_section_with_changes(self):
        valid = {
            "valid": True,
            "summary": {"total_added": 2, "total_removed": 1},
            "categories": {
                "processes": {"label": "Prozesse (nach exe)",
                              "added": [{"name": "a.exe", "exe": "C:/a.exe"}, {"name": "b.exe", "exe": "C:/b.exe"}],
                              "removed": [{"name": "c.exe", "exe": "C:/c.exe"}]},
                "services": {"label": "Auto-Start-Dienste", "added": [], "removed": []},
            },
        }
        sec = section(build_report(make_snapshot(), diff_result=valid), "Snapshot-Diff")
        self.assertEqual(sec.severity, SEV_WARN)
        self.assertEqual(dict(sec.kv), {"Neu": "2", "Verschwunden": "1"})
        # Phase 2.1: konkrete Einträge statt nur Zahlen
        self.assertEqual(sec.bullets, [
            "Prozesse (nach exe): +2 / -1",
            "+ Prozesse (nach exe): a.exe (C:/a.exe)",
            "+ Prozesse (nach exe): b.exe (C:/b.exe)",
            "− Prozesse (nach exe): c.exe (C:/c.exe)",
        ])

    def test_diff_entries_are_capped_per_category(self):
        many = [{"name": f"p{i}.exe", "exe": f"C:/p{i}.exe"} for i in range(60)]
        valid = {"valid": True, "summary": {"total_added": 60, "total_removed": 0},
                 "categories": {"processes": {"label": "P", "added": many, "removed": []}}}
        sec = section(build_report(make_snapshot(), diff_result=valid), "Snapshot-Diff")
        self.assertEqual(sum(1 for b in sec.bullets if b.startswith("+ P: p")), 50)
        self.assertIn("+ P: … und 10 weitere", sec.bullets)

    def test_diff_section_without_changes_is_info(self):
        valid = {"valid": True, "summary": {"total_added": 0, "total_removed": 0}, "categories": {}}
        sec = section(build_report(make_snapshot(), diff_result=valid), "Snapshot-Diff")
        self.assertEqual(sec.severity, SEV_INFO)


class RenderTests(unittest.TestCase):
    def test_markdown_contains_hostname_and_sections(self):
        md = render_markdown(build_report(make_snapshot(hostname="MYHOST")))
        self.assertIn("# IR-Report – MYHOST", md)
        self.assertIn("## Findings", md)
        self.assertIn("## System", md)

    def test_markdown_marks_warn_section(self):
        md = render_markdown(build_report(make_snapshot(susp_proc=1)))
        self.assertIn("[WARN] Prozesse", md)

    def test_html_is_wellformed_and_escapes(self):
        snap = make_snapshot()
        # XSS-Versuch über einen Prozess-Pfad
        snap["processes"]["suspicious"] = [{"pid": 1, "name": "<script>", "exe": "C:/x&y.exe"}]
        snap["processes"]["summary"]["suspicious_count"] = 1
        out = render_html(build_report(snap))
        self.assertTrue(out.startswith("<!DOCTYPE html>"))
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("x&amp;y.exe", out)
        self.assertNotIn("<script>", out)


class WriteReportTests(unittest.TestCase):
    def test_extension_selects_markdown(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.md")
            fmt = write_report(path, make_snapshot())
            with open(path, encoding="utf-8") as f:
                content = f.read()
        self.assertEqual(fmt, "markdown")
        self.assertTrue(content.startswith("# IR-Report"))

    def test_extension_selects_html(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.html")
            fmt = write_report(path, make_snapshot())
            with open(path, encoding="utf-8") as f:
                content = f.read()
        self.assertEqual(fmt, "html")
        self.assertTrue(content.startswith("<!DOCTYPE html>"))

    def test_unknown_extension_defaults_to_markdown(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.txt")
            fmt = write_report(path, make_snapshot())
        self.assertEqual(fmt, "markdown")


if __name__ == "__main__":
    unittest.main()
