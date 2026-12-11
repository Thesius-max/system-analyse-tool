"""
Vertragstest für den Snapshot von collect_system_info() (Phase 6.1).

Hintergrund: diff.py, ioc.py, report.py und report_export.py lesen den
Snapshot fast überall mit `.get(...)`. Benennt ein Collector einen Schlüssel um,
crasht deshalb nichts – IOC-Abgleich und Diff finden dann aber *still* nichts
mehr. Dieser Test hält die Schlüssel fest, die die nachgelagerten Schichten
tatsächlich lesen.

Es laufen die **echten** Collector-Funktionen. Gemockt sind nur langsame bzw.
nicht deterministische Quellen: `cpu_percent` (0,5 s Wartezeit), py-cpuinfo
(startet einen Subprozess, ~1,4 s) und die PowerShell-Aufrufe (Scheduled Tasks, GPU-WMI), die durch kleine Beispiel-JSONs
ersetzt werden, damit auch die Listeneinträge geprüft werden können.

Zusätzlich wird geprüft, dass die Fake-Daten in tests/test_collect.py den
Vertrag erfüllen – sonst testen die übrigen Tests gegen eine erfundene Form.
"""

import json
import subprocess
import unittest
from unittest import mock

import collectors
from tests.test_collect import collect as collect_fake

# --- Vertrag: Pflichtschlüssel je Abschnitt bzw. je Listeneintrag ----------

TOP_LEVEL = {
    "meta", "os", "cpu", "memory", "disk", "network", "network_connections",
    "persistence", "gpus", "processes", "collector_errors",
}

DICT_SECTIONS = {
    "meta": {"schema", "tool_version", "created", "is_admin"},
    "os": {"hostname", "os", "os_release", "os_version", "architecture"},
    "cpu": {"name", "architecture", "bits", "physical_cores", "logical_cores",
            "current_freq_mhz", "max_freq_mhz", "per_cpu_usage_percent"},
    "memory": {"total_bytes", "used_bytes", "available_bytes", "percent_used"},
    "disk": {"mount_point", "total_bytes", "used_bytes", "free_bytes", "percent_used"},
    "network_connections": {"all", "listening", "established", "summary", "errors"},
    "persistence": {"supported", "registry_run", "startup_folders", "scheduled_tasks",
                    "services", "drivers", "summary", "errors"},
    "processes": {"all", "suspicious", "unknown", "summary", "errors"},
}

SUMMARIES = {
    "network_connections": {"total", "listening_count", "established_count", "without_process"},
    "persistence": {"registry_run_count", "startup_items_count", "scheduled_tasks_count",
                    "autostart_services_count", "drivers_count", "suspicious_count",
                    "low_suspicion_count"},
    "processes": {"total_processes", "suspicious_count", "unknown_count",
                  "low_suspicion_count", "errors"},
}

CONNECTION_ITEM = {"pid", "process", "exe", "proto", "local_address", "local_port",
                   "remote_address", "remote_port", "status"}

# Bewertung der gemeinsamen Heuristik (collectors/_heuristics.py)
SUSPICION = {"suspicious", "suspicion_level", "suspicious_reason"}

# Collector-interne Fehler: diff.py unterscheidet total/partiell darüber
ERROR_ITEM = {"source", "error", "msg", "category", "total"}

# (Abschnitt, Unterliste oder None für Top-Level-Liste) -> Pflichtschlüssel je Eintrag
LIST_ITEMS = {
    ("network", None): {"name", "mac", "ipv4"},
    ("gpus", None): {"id", "name", "vendor", "memory_total_mb", "memory_used_mb",
                     "load_percent", "temperature_c", "driver_version"},
    ("network_connections", "all"): CONNECTION_ITEM,
    ("network_connections", "listening"): CONNECTION_ITEM,
    ("network_connections", "established"): CONNECTION_ITEM,
    ("network_connections", "errors"): ERROR_ITEM,
    ("persistence", "registry_run"): {"hive", "key_path", "name", "command", "kind",
                                      "user", "sid"} | SUSPICION,
    ("persistence", "startup_folders"): {"scope", "user", "folder", "entry", "path",
                                         "target", "arguments"} | SUSPICION,
    ("persistence", "scheduled_tasks"): {"name", "path", "state", "author", "execute",
                                         "arguments", "execute_resolved", "actions",
                                         "is_microsoft"} | SUSPICION,
    ("persistence", "services"): {"name", "display_name", "start_type", "status",
                                  "binpath", "username"} | SUSPICION,
    ("persistence", "drivers"): {"name", "display_name", "image_path", "start", "type"} | SUSPICION,
    ("persistence", "errors"): ERROR_ITEM,
    ("processes", "all"): {"pid", "name", "exe", "username", "cmdline"} | SUSPICION,
    ("processes", "suspicious"): {"pid", "name", "exe"} | SUSPICION,
    ("processes", "unknown"): {"pid", "name", "exe"},
}

TASK_ACTION_ITEM = {"type", "execute", "arguments", "execute_resolved", "class_id"}

# --- Beispielausgaben der PowerShell-Aufrufe --------------------------------


def _ps_exec(execute, arguments=None):
    return {"Execute": execute, "Arguments": arguments, "ClassId": None, "Data": None}


TASKS_JSON = json.dumps([
    {"Name": "Updater", "Path": "\\", "State": "Ready", "Author": "x",
     "Actions": [_ps_exec("C:\\Users\\x\\Downloads\\u.exe", "/q")]},
    {"Name": "Defrag", "Path": "\\Microsoft\\Windows\\", "State": "Ready", "Author": None,
     "Actions": [_ps_exec("%windir%\\system32\\defrag.exe"),
                 {"Execute": None, "Arguments": None, "ClassId": "{0000}", "Data": None}]},
])
GPU_JSON = json.dumps({"Name": "Test GPU", "AdapterRAM": 1073741824,
                       "DriverVersion": "1.0", "PNPDeviceID": "PCI\\VEN_8086"})


def _completed(stdout):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


def _fake_powershell(cmd, *args, **kwargs):
    # persistence und gpu teilen sich dasselbe subprocess-Modul -> ein Patch,
    # Antwort je nach PowerShell-Befehl. Ein unbekannter Aufruf würde im
    # Collector als Fehler geschluckt -> test_no_swallowed_test_errors.
    script = cmd[-1]
    if "Get-ScheduledTask" in script:
        return _completed(TASKS_JSON)
    if "Win32_VideoController" in script:
        return _completed(GPU_JSON)
    if "WScript.Shell" in script:
        paths = [p for p in kwargs["env"]["SYSINFO_LNK_FILES"].split("\n") if p]
        return _completed(json.dumps([{"Path": p, "Target": "C:\\app.exe", "Arguments": None}
                                      for p in paths]))
    raise AssertionError(f"unerwarteter Subprozess: {cmd}")


def collect_real():
    """Echte Collector, nur langsame/nicht deterministische Quellen gemockt."""
    with mock.patch("collectors.cpu.psutil.cpu_percent", return_value=[1.0, 2.0]), \
         mock.patch("collectors.cpu._get_cpu_info_raw", return_value={"brand_raw": "CPU", "arch": "X86_64", "bits": 64}), \
         mock.patch("subprocess.run", side_effect=_fake_powershell):
        return collectors.collect_system_info()


class ContractMixin:
    """Prüft einen Snapshot gegen den Vertrag."""

    snapshot: dict

    def test_top_level_keys(self):
        self.assertEqual(set(self.snapshot), TOP_LEVEL)

    def test_no_collector_errors(self):
        self.assertEqual(self.snapshot["collector_errors"], [])

    def test_dict_sections(self):
        for section, keys in DICT_SECTIONS.items():
            with self.subTest(section=section):
                self.assertIsInstance(self.snapshot[section], dict)
                missing = keys - set(self.snapshot[section])
                self.assertFalse(missing, f"{section}: fehlende Schlüssel {missing}")

    def test_summaries(self):
        for section, keys in SUMMARIES.items():
            with self.subTest(section=section):
                missing = keys - set(self.snapshot[section]["summary"])
                self.assertFalse(missing, f"{section}.summary: fehlende Schlüssel {missing}")

    def test_list_items(self):
        for (section, sub), keys in LIST_ITEMS.items():
            items = self.snapshot[section] if sub is None else self.snapshot[section][sub]
            self.assertIsInstance(items, list, f"{section}.{sub}")
            for item in items:
                with self.subTest(section=section, sub=sub):
                    missing = keys - set(item)
                    self.assertFalse(missing, f"{section}.{sub}: fehlende Schlüssel {missing}")

    def test_task_actions(self):
        for t in self.snapshot["persistence"]["scheduled_tasks"]:
            for a in t["actions"]:
                missing = TASK_ACTION_ITEM - set(a)
                self.assertFalse(missing, f"Task-Aktion: fehlende Schlüssel {missing}")

    def test_json_serialisable(self):
        json.dumps(self.snapshot)


class RealCollectorContractTests(ContractMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = collect_real()

    def test_mocked_sources_produce_items(self):
        # Sicherstellen, dass die Listenprüfung nicht ins Leere läuft
        self.assertTrue(self.snapshot["processes"]["all"])
        self.assertTrue(self.snapshot["gpus"])
        if self.snapshot["persistence"]["supported"]:
            tasks = self.snapshot["persistence"]["scheduled_tasks"]
            self.assertEqual([t["name"] for t in tasks], ["Updater", "Defrag"])
            self.assertTrue(tasks[0]["suspicious"])
            self.assertTrue(tasks[1]["is_microsoft"])
            # %windir% aufgelöst (Phase 1.1), ComHandler erhalten (Phase 1.7)
            self.assertTrue(tasks[1]["execute_resolved"].lower().endswith("\\system32\\defrag.exe"))
            self.assertNotIn("%", tasks[1]["execute_resolved"])
            self.assertEqual([a["type"] for a in tasks[1]["actions"]], ["exec", "com"])

    def test_no_swallowed_test_errors(self):
        # Ein nicht gemockter Subprozess (AssertionError in _fake_powershell)
        # würde im Collector als Fehler geschluckt und den Test entwerten
        for section in ("persistence", "network_connections", "processes"):
            for e in self.snapshot[section].get("errors", []):
                self.assertNotEqual(e.get("error"), "AssertionError", e)


class FakeSnapshotContractTests(ContractMixin, unittest.TestCase):
    """Die Fake-Daten der übrigen Tests müssen dieselbe Form haben."""

    @classmethod
    def setUpClass(cls):
        cls.snapshot = collect_fake()


if __name__ == "__main__":
    unittest.main()
