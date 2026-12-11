"""
Tests für collectors.collect_system_info() (Registry + Fehlerisolation).

Regression Phase 0.2: Wirft ein einzelner Collector, muss der Snapshot
trotzdem alle Schlüssel enthalten, der Fehler in `collector_errors` stehen
und – entscheidend – die nachgelagerten Schichten (Terminal-Ausgabe,
Datei-Report, IOC-Abgleich, Diff) dürfen nicht crashen. Alle Collector sind
gemockt (keine echten Systemaufrufe, schnell und deterministisch).
"""

import copy
import io
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest import mock

import collectors
from diff import compute_diff
from ioc import match_iocs
from report import print_human_readable
from report_export import build_report, render_html, render_markdown

# Form muss dem Vertrag in tests/test_contract.py entsprechen (wird dort geprüft)
_LISTEN = {"pid": 10, "process": "web.exe", "exe": "C:\\web.exe", "username": "user",
           "proto": "TCP", "family": "IPv4", "local_address": "0.0.0.0", "local_port": 80,
           "remote_address": None, "remote_port": None, "status": "LISTEN"}

_NOT_SUSPICIOUS = {"suspicious": False, "suspicion_level": None, "suspicious_reason": None}

FAKE = {
    "get_meta": {"schema": 2, "tool_version": "test", "created": "2026-01-01T00:00:00+01:00",
                 "is_admin": True},
    "get_os_info": {"hostname": "HOST", "os": "Windows", "os_release": "11",
                    "architecture": "AMD64", "os_version": "10.0"},
    "get_cpu_info": {"name": "CPU", "architecture": "X86_64", "bits": 64,
                     "physical_cores": 2, "logical_cores": 4, "current_freq_mhz": None,
                     "max_freq_mhz": None, "per_cpu_usage_percent": [1.0]},
    "get_memory_info": {"total_bytes": 2**33, "used_bytes": 2**32,
                        "available_bytes": 2**32, "percent_used": 50.0},
    "get_disk_info": {"mount_point": "C:\\", "total_bytes": 2**36, "used_bytes": 2**35,
                      "free_bytes": 2**35, "percent_used": 50.0},
    "get_network_info": [{"name": "eth0", "mac": "00:11", "ipv4": "10.0.0.1"}],
    "get_network_connections": {
        "summary": {"total": 1, "listening_count": 1, "established_count": 0, "without_process": 0},
        "errors": [],
        "listening": [_LISTEN],
        "established": [],
        "all": [_LISTEN],
    },
    "get_persistence": {
        "supported": True,
        "registry_run": [{"hive": "HKLM", "key_path": "SOFTWARE\\...\\Run", "name": "App",
                          "command": "C:\\app.exe", "kind": "run", "user": None, "sid": None,
                          **_NOT_SUSPICIOUS}],
        "startup_folders": [{"scope": "user", "user": "user", "folder": "C:\\Users\\user\\...\\Startup",
                             "entry": "App.lnk", "path": "C:\\Users\\user\\...\\Startup\\App.lnk",
                             "target": "C:\\app.exe", "arguments": None, **_NOT_SUSPICIOUS}],
        "scheduled_tasks": [{"name": "T", "path": "\\", "state": "Ready", "author": None,
                             "execute": "C:\\t.exe", "arguments": None,
                             "execute_resolved": "C:\\t.exe",
                             "actions": [{"type": "exec", "execute": "C:\\t.exe", "arguments": None,
                                          "execute_resolved": "C:\\t.exe", "class_id": None,
                                          "data": None}],
                             "is_microsoft": False, **_NOT_SUSPICIOUS}],
        "services": [{"name": "Svc", "display_name": "Svc", "start_type": "automatic",
                      "status": "running", "binpath": "C:\\svc.exe", "username": "LocalSystem",
                      **_NOT_SUSPICIOUS}],
        "drivers": [{"name": "drv", "display_name": None, "image_path": "\\SystemRoot\\drv.sys",
                     "start": "system", "type": "kernel", **_NOT_SUSPICIOUS}],
        "summary": {"registry_run_count": 1, "startup_items_count": 1,
                    "scheduled_tasks_count": 1, "autostart_services_count": 1,
                    "drivers_count": 1, "suspicious_count": 0, "low_suspicion_count": 0},
        "errors": [],
    },
    "get_gpu_info": [],
    "analyze_processes": {
        "summary": {"total_processes": 1, "suspicious_count": 0, "unknown_count": 0,
                    "low_suspicion_count": 0, "errors": 0},
        "suspicious": [], "unknown": [], "errors": [],
        "all": [{"pid": 10, "name": "web.exe", "exe": "C:\\web.exe",
                 "username": "user", "cmdline": ["C:\\web.exe"], **_NOT_SUSPICIOUS}],
    },
}

# Collector-Funktion -> Snapshot-Schlüssel
KEY_OF = {
    "get_meta": "meta",
    "get_os_info": "os", "get_cpu_info": "cpu", "get_memory_info": "memory",
    "get_disk_info": "disk", "get_network_info": "network",
    "get_network_connections": "network_connections", "get_persistence": "persistence",
    "get_gpu_info": "gpus", "analyze_processes": "processes",
}

EMPTY_IOCS = {"sha256": set(), "md5": set(), "ip": {"1.2.3.4"}, "filename": {"evil.exe"}}


def collect(failing: str | None = None):
    """collect_system_info() mit gemockten Collectorn; `failing` wirft."""
    with ExitStack() as stack:
        for fn, value in FAKE.items():
            if fn == failing:
                stack.enter_context(mock.patch(f"collectors.{fn}", side_effect=RuntimeError("boom")))
            else:
                # tiefe Kopie: Tests dürfen den Snapshot verändern, ohne FAKE
                # für nachfolgende Tests zu verfälschen
                stack.enter_context(mock.patch(f"collectors.{fn}", return_value=copy.deepcopy(value)))
        return collectors.collect_system_info()


class CollectTests(unittest.TestCase):
    def test_happy_path_has_all_keys_and_no_errors(self):
        snap = collect()
        self.assertEqual(set(snap), set(KEY_OF.values()) | {"collector_errors"})
        self.assertEqual(snap["collector_errors"], [])

    def test_each_failing_collector_is_isolated(self):
        for fn, key in KEY_OF.items():
            with self.subTest(collector=fn):
                snap = collect(failing=fn)

                # Snapshot vollständig, Fallback typgleich, Fehler vermerkt
                self.assertEqual(set(snap), set(KEY_OF.values()) | {"collector_errors"})
                self.assertIsInstance(snap[key], type(FAKE[fn]))
                self.assertFalse(snap[key])
                self.assertEqual(
                    snap["collector_errors"],
                    [{"collector": key, "error": "RuntimeError", "msg": "boom"}],
                )

                # Nachgelagerte Schichten dürfen nicht crashen
                out = io.StringIO()
                with redirect_stdout(out):
                    print_human_readable(snap)
                self.assertIn("Collector-Fehler", out.getvalue())

                report = build_report(snap)
                self.assertIn("Collector-Fehler", render_html(report))
                self.assertIn("Collector-Fehler", render_markdown(report))
                match_iocs(snap, EMPTY_IOCS)

    def test_keyboard_interrupt_is_not_swallowed(self):
        with mock.patch("collectors.get_os_info", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                collectors.collect_system_info()

    def test_report_severity_at_least_warn_on_collector_error(self):
        report = build_report(collect(failing="get_gpu_info"))
        self.assertEqual(dict(report.meta)["Schweregrad"], "WARN")


class DiffWithFailedCollectorTests(unittest.TestCase):
    def test_failed_persistence_is_not_compared(self):
        baseline = collect()
        current = collect(failing="get_persistence")
        result = compute_diff(baseline, current)
        for cid in ("registry_run", "startup_folders", "scheduled_tasks", "services"):
            self.assertTrue(result["categories"][cid]["unavailable"], cid)
        # leerer Fallback darf nicht als "Task entfernt" erscheinen
        self.assertEqual(result["summary"]["total_removed"], 0)
        # andere Kategorien bleiben vergleichbar
        self.assertFalse(result["categories"]["processes"]["unavailable"])

    def test_failure_in_baseline_also_counts(self):
        result = compute_diff(collect(failing="analyze_processes"), collect())
        self.assertTrue(result["categories"]["processes"]["unavailable"])
        self.assertEqual(result["summary"]["total_added"], 0)


if __name__ == "__main__":
    unittest.main()
