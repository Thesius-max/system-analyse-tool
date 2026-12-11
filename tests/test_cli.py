"""
Tests für systeminfo.main() und das atomare Schreiben (report_export).

Regression Phase 0.5: JSON wird vor jeder Ausgabe geschrieben, jede
Schreiboperation scheitert einzeln (kein Totalverlust), Dateien werden atomar
geschrieben (keine 0-Byte-/Temp-Reste), Surrogate brechen nicht ab.
Regression Phase 0.7: Eingabedateien werden vor dem Sammeln geladen; eine
kaputte Baseline bricht ab, eine kaputte IOC-Datei nur den IOC-Abgleich.

`collect_system_info` ist gemockt (keine echten Systemaufrufe).
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import systeminfo
from report_export import write_text_atomic
from tests.test_collect import collect


def run_main(*argv: str, snapshot=None) -> tuple[str, mock.Mock]:
    """Ruft main() mit argv auf; gibt (stdout, collect-Mock) zurück."""
    snap = snapshot if snapshot is not None else collect()
    out = io.StringIO()
    with mock.patch.object(sys, "argv", ["systeminfo.py", *argv]), \
         mock.patch("systeminfo.collect_system_info", return_value=snap) as coll, \
         redirect_stdout(out):
        systeminfo.main()
    return out.getvalue(), coll


class AtomicWriteTests(unittest.TestCase):
    def test_missing_directory_raises_and_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "fehlt", "r.json")
            with self.assertRaises(OSError):
                write_text_atomic(target, "x")
            self.assertEqual(os.listdir(d), [])

    def test_surrogate_is_escaped_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "r.md")
            write_text_atomic(target, "ok \udcff ende")
            with open(target, encoding="utf-8") as f:
                self.assertIn("ok \\udcff ende", f.read())
            self.assertEqual(os.listdir(d), ["r.md"])

    def test_failed_replace_keeps_old_file_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "r.json")
            with open(target, "w", encoding="utf-8") as f:
                f.write("alt")
            with mock.patch("report_export.os.replace", side_effect=PermissionError("gesperrt")):
                with self.assertRaises(PermissionError):
                    write_text_atomic(target, "neu")
            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "alt")
            self.assertEqual(os.listdir(d), ["r.json"])


class WriteOrderTests(unittest.TestCase):
    def test_json_written_even_if_report_dir_missing(self):
        with tempfile.TemporaryDirectory() as d:
            js = os.path.join(d, "out.json")
            rep = os.path.join(d, "fehlt", "r.html")
            out, _ = run_main("--json", js, "--report", rep)
            with open(js, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["os"]["hostname"], "HOST")
            self.assertIn("Report konnte nicht gespeichert werden", out)

    def test_report_written_even_if_json_dir_missing(self):
        with tempfile.TemporaryDirectory() as d:
            js = os.path.join(d, "fehlt", "out.json")
            rep = os.path.join(d, "r.md")
            out, _ = run_main("--json", js, "--report", rep)
            self.assertTrue(os.path.getsize(rep) > 0)
            self.assertIn("JSON konnte nicht gespeichert werden", out)

    def test_json_written_before_rendering(self):
        # Crasht die Terminal-Ausgabe, muss das JSON trotzdem schon existieren
        with tempfile.TemporaryDirectory() as d:
            js = os.path.join(d, "out.json")
            with mock.patch("systeminfo.print_human_readable", side_effect=RuntimeError("render")):
                with self.assertRaises(RuntimeError):
                    run_main("--json", js)
            self.assertTrue(os.path.exists(js))

    def test_surrogate_in_snapshot_does_not_lose_report(self):
        snap = collect()
        snap["os"]["hostname"] = "HOST-\udcff"
        with tempfile.TemporaryDirectory() as d:
            js, rep = os.path.join(d, "o.json"), os.path.join(d, "r.html")
            run_main("--json", js, "--report", rep, snapshot=snap)
            self.assertTrue(os.path.getsize(js) > 0)
            self.assertTrue(os.path.getsize(rep) > 0)


class InputFileTests(unittest.TestCase):
    def test_broken_baseline_aborts_before_collecting(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "b.json")
            with open(base, "w", encoding="utf-8") as f:
                f.write('{"os": null}')
            out, coll = run_main("--diff", base)
        coll.assert_not_called()
        self.assertIn("Baseline konnte nicht gelesen werden", out)

    def test_baseline_with_bom_is_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "b.json")
            with open(base, "w", encoding="utf-8-sig") as f:
                json.dump(collect(), f)
            out, coll = run_main("--diff", base)
        coll.assert_called_once()
        self.assertNotIn("Baseline konnte nicht gelesen werden", out)

    def test_broken_ioc_file_warns_and_continues(self):
        with tempfile.TemporaryDirectory() as d:
            iocs = os.path.join(d, "iocs.txt")
            with open(iocs, "wb") as f:
                f.write(b"evil\xff\xfe.exe\n")  # kein gültiges UTF-8
            js = os.path.join(d, "o.json")
            out, coll = run_main("--ioc", iocs, "--json", js)
            self.assertTrue(os.path.exists(js))
        coll.assert_called_once()
        self.assertIn("IOC-Abgleich entfällt", out)
        # Warnung kommt vor der Sammlung/Ausgabe
        self.assertLess(out.index("IOC-Abgleich entfällt"), out.index("SYSTEM-INFORMATIONEN"))

    def test_unrecognized_ioc_lines_are_reported_up_front(self):
        # Phase 1.3: Warnung mit Zeilennummer vor der Sammlung, Abgleich läuft
        with tempfile.TemporaryDirectory() as d:
            iocs = os.path.join(d, "iocs.txt")
            with open(iocs, "w", encoding="utf-8") as f:
                f.write("web.exe\nC:\\Tools\\evil.exe\n")
            out, _ = run_main("--ioc", iocs)
        self.assertIn("1 IOC-Zeile(n) nicht erkannt", out)
        self.assertIn("Zeile 2: C:\\Tools\\evil.exe", out)
        self.assertLess(out.index("nicht erkannt"), out.index("SYSTEM-INFORMATIONEN"))
        self.assertIn("[!] [filename] web.exe", out)


SCAN_RESULT = {
    "host": "127.0.0.1", "resolved_ip": "127.0.0.1", "ports_requested": [22, 80],
    "open_ports": [{"port": 80, "service": "http"}], "errors": [],
}


class ModeTests(unittest.TestCase):
    """Phase 6.2: die drei Modi des Orchestrators."""

    def test_portscan_mode_does_not_collect(self):
        with tempfile.TemporaryDirectory() as d:
            js = os.path.join(d, "scan.json")
            with mock.patch("systeminfo.scan_ports", return_value=SCAN_RESULT) as scan:
                out, coll = run_main("--scan-ports", "127.0.0.1", "--ports", "22,80", "--json", js)
            with open(js, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["open_ports"], [{"port": 80, "service": "http"}])
        coll.assert_not_called()
        scan.assert_called_once_with("127.0.0.1", port_spec="22,80")
        self.assertIn("PORTSCAN-ERGEBNIS", out)
        self.assertNotIn("SYSTEM-INFORMATIONEN", out)

    def test_portscan_default_ports(self):
        with mock.patch("systeminfo.scan_ports", return_value=SCAN_RESULT) as scan:
            run_main("--scan-ports", "localhost")
        scan.assert_called_once_with("localhost", port_spec="1-1024")

    def test_diff_mode_reports_new_process_and_saves_new_baseline(self):
        baseline = collect()
        current = collect()
        current["processes"]["all"].append(
            {"pid": 99, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe", "username": None, "cmdline": None}
        )
        with tempfile.TemporaryDirectory() as d:
            base, new = os.path.join(d, "b.json"), os.path.join(d, "n.json")
            with open(base, "w", encoding="utf-8") as f:
                json.dump(baseline, f)
            out, coll = run_main("--diff", base, "--json", new, snapshot=current)
            with open(new, encoding="utf-8") as f:
                self.assertEqual(len(json.load(f)["processes"]["all"]), 2)
        coll.assert_called_once()
        self.assertIn("SNAPSHOT-DIFF", out)
        self.assertIn("+ evil.exe", out)
        self.assertNotIn("SYSTEM-INFORMATIONEN", out)

    def test_diff_mode_missing_baseline_file(self):
        out, coll = run_main("--diff", os.path.join(tempfile.gettempdir(), "gibt-es-nicht-4711.json"))
        coll.assert_not_called()
        self.assertIn("Baseline konnte nicht gelesen werden", out)

    def test_standard_mode_with_ioc_hit_in_terminal_and_report(self):
        with tempfile.TemporaryDirectory() as d:
            iocs, rep = os.path.join(d, "iocs.txt"), os.path.join(d, "r.md")
            with open(iocs, "w", encoding="utf-8") as f:
                f.write("web.exe\n")
            out, coll = run_main("--ioc", iocs, "--report", rep)
            with open(rep, encoding="utf-8") as f:
                report = f.read()
        coll.assert_called_once()
        self.assertIn("SYSTEM-INFORMATIONEN", out)
        self.assertIn("[!] [filename] web.exe", out)
        self.assertIn("[HOCH] IOC-Abgleich", report)

    def test_standard_mode_without_options_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            cwd = os.getcwd()
            os.chdir(d)
            try:
                out, _ = run_main()
            finally:
                os.chdir(cwd)
            self.assertEqual(os.listdir(d), [])
        self.assertIn("SYSTEM-INFORMATIONEN", out)
        self.assertNotIn("gespeichert", out)


if __name__ == "__main__":
    unittest.main()
