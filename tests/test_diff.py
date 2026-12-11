"""
Tests für diff.compute_diff().

Stdlib-unittest, läuft ohne Zusatzpaket via `py -m unittest discover -s tests -t .`
(und wird zugleich von pytest erkannt).

Die Tests treiben die öffentliche Funktion `compute_diff` über kleine,
handgebaute Snapshots – die Identitätsfunktionen werden also über das Verhalten
geprüft, nicht direkt.
"""

import json
import os
import tempfile
import unittest

from diff import compute_diff, load_baseline


# --- Hilfsfunktionen zum Bau von Snapshots/Items ---------------------------

def make_snapshot(
    hostname="HOST1",
    listening=None,
    registry=None,
    startup=None,
    tasks=None,
    services=None,
    processes=None,
):
    """Baut einen vollständigen Snapshot im Format von collect_system_info()."""
    return {
        "os": {"hostname": hostname},
        "network_connections": {"listening": listening or []},
        "persistence": {
            "registry_run": registry or [],
            "startup_folders": startup or [],
            "scheduled_tasks": tasks or [],
            "services": services or [],
            "drivers": [],
        },
        "processes": {"all": processes or []},
    }


def sock(port, proto="TCP", addr="0.0.0.0", process="svchost.exe", pid=100):
    return {
        "proto": proto,
        "local_address": addr,
        "local_port": port,
        "process": process,
        "pid": pid,
    }


def reg(name, command="C:/app.exe", hive="HKCU", key_path="k"):
    return {"hive": hive, "key_path": key_path, "name": name, "command": command}


def proc(name, exe, pid=1):
    return {"name": name, "exe": exe, "pid": pid}


def task(name, execute, path="\\", arguments=None):
    return {"name": name, "path": path, "execute": execute, "arguments": arguments}


# --- Tests -----------------------------------------------------------------

class ValidityTests(unittest.TestCase):
    def test_identical_snapshots_have_no_changes(self):
        snap = make_snapshot(
            listening=[sock(135)],
            registry=[reg("Legit")],
            processes=[proc("a.exe", "C:/a.exe")],
        )
        # bewusst zwei gleich aufgebaute, aber separate Dicts
        result = compute_diff(make_snapshot(
            listening=[sock(135)],
            registry=[reg("Legit")],
            processes=[proc("a.exe", "C:/a.exe")],
        ), snap)

        self.assertTrue(result["valid"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["summary"]["total_added"], 0)
        self.assertEqual(result["summary"]["total_removed"], 0)

    def test_baseline_without_os_is_invalid(self):
        result = compute_diff({"processes": {"all": []}}, make_snapshot())
        self.assertFalse(result["valid"])
        self.assertIn("os", result["error"])
        self.assertEqual(result["summary"]["total_added"], 0)

    def test_portscan_json_as_baseline_is_invalid(self):
        portscan = {"host": "127.0.0.1", "resolved_ip": "127.0.0.1", "open_ports": []}
        result = compute_diff(portscan, make_snapshot())
        self.assertFalse(result["valid"])

    def test_non_dict_baseline_is_invalid(self):
        result = compute_diff(None, make_snapshot())
        self.assertFalse(result["valid"])

    def test_hostnames_are_extracted(self):
        result = compute_diff(make_snapshot(hostname="OLD"), make_snapshot(hostname="NEW"))
        self.assertEqual(result["baseline_host"], "OLD")
        self.assertEqual(result["current_host"], "NEW")


class ListeningTests(unittest.TestCase):
    def test_new_listening_socket_is_added(self):
        base = make_snapshot(listening=[sock(135)])
        curr = make_snapshot(listening=[sock(135), sock(4444, process="evil.exe", pid=999)])
        cat = compute_diff(base, curr)["categories"]["listening"]
        self.assertEqual([c["local_port"] for c in cat["added"]], [4444])
        self.assertEqual(cat["removed"], [])

    def test_removed_listening_socket(self):
        base = make_snapshot(listening=[sock(135), sock(445)])
        curr = make_snapshot(listening=[sock(135)])
        cat = compute_diff(base, curr)["categories"]["listening"]
        self.assertEqual([c["local_port"] for c in cat["removed"]], [445])
        self.assertEqual(cat["added"], [])

    def test_same_port_different_process_is_a_change(self):
        # gleicher Port, aber anderer Prozess -> anderer Identitätsschlüssel
        base = make_snapshot(listening=[sock(8080, process="nginx.exe")])
        curr = make_snapshot(listening=[sock(8080, process="evil.exe")])
        cat = compute_diff(base, curr)["categories"]["listening"]
        self.assertEqual(len(cat["added"]), 1)
        self.assertEqual(len(cat["removed"]), 1)


class PersistenceTests(unittest.TestCase):
    def test_registry_added_and_removed(self):
        base = make_snapshot(registry=[reg("Legit")])
        curr = make_snapshot(registry=[reg("Backdoor", command="C:/Temp/evil.exe")])
        cat = compute_diff(base, curr)["categories"]["registry_run"]
        self.assertEqual([e["name"] for e in cat["added"]], ["Backdoor"])
        self.assertEqual([e["name"] for e in cat["removed"]], ["Legit"])

    def test_scheduled_task_hijack_shows_add_and_remove(self):
        # gleicher Task-Name, aber neues Execute-Ziel (Hijack)
        base = make_snapshot(tasks=[task("Updater", "C:/legit/upd.exe")])
        curr = make_snapshot(tasks=[task("Updater", "C:/Temp/evil.exe")])
        cat = compute_diff(base, curr)["categories"]["scheduled_tasks"]
        self.assertEqual([t["execute"] for t in cat["added"]], ["C:/Temp/evil.exe"])
        self.assertEqual([t["execute"] for t in cat["removed"]], ["C:/legit/upd.exe"])


class ProcessTests(unittest.TestCase):
    def test_identity_ignores_pid(self):
        base = make_snapshot(processes=[proc("a.exe", "C:/a.exe", pid=10)])
        curr = make_snapshot(processes=[proc("a.exe", "C:/a.exe", pid=99)])
        cat = compute_diff(base, curr)["categories"]["processes"]
        self.assertEqual(cat["added"], [])
        self.assertEqual(cat["removed"], [])

    def test_duplicate_instances_collapse_to_one_identity(self):
        # mehrere Instanzen gleicher (name, exe) -> eine Identität, keine Änderung
        base = make_snapshot(processes=[proc("chrome.exe", "C:/chrome.exe", pid=1)])
        curr = make_snapshot(processes=[
            proc("chrome.exe", "C:/chrome.exe", pid=2),
            proc("chrome.exe", "C:/chrome.exe", pid=3),
        ])
        cat = compute_diff(base, curr)["categories"]["processes"]
        self.assertEqual(cat["added"], [])
        self.assertEqual(cat["removed"], [])

    def test_new_exe_is_added(self):
        base = make_snapshot(processes=[proc("a.exe", "C:/a.exe")])
        curr = make_snapshot(processes=[proc("a.exe", "C:/a.exe"), proc("evil.exe", "C:/Temp/evil.exe")])
        cat = compute_diff(base, curr)["categories"]["processes"]
        self.assertEqual([p["name"] for p in cat["added"]], ["evil.exe"])


class RobustnessTests(unittest.TestCase):
    def test_old_baseline_missing_categories_marked_unavailable(self):
        # Baseline aus der Zeit vor network_connections/persistence
        old_baseline = {"os": {"hostname": "HOST1"}, "processes": {"all": []}}
        curr = make_snapshot(listening=[sock(4444)], registry=[reg("Foo")])
        result = compute_diff(old_baseline, curr)

        self.assertTrue(result["valid"])
        # fehlende Kategorien -> nicht als "alles neu" gewertet
        self.assertTrue(result["categories"]["listening"]["unavailable"])
        self.assertTrue(result["categories"]["registry_run"]["unavailable"])
        self.assertEqual(result["categories"]["listening"]["added"], [])
        self.assertEqual(result["summary"]["total_added"], 0)
        self.assertIn("Lauschende Sockets", result["unavailable_categories"])
        self.assertIn("Registry-Autostart", result["unavailable_categories"])

    def test_current_missing_section_is_unavailable_not_all_removed(self):
        # Phase 1.6 (bewusste Verhaltensänderung): fehlt der Abschnitt im
        # aktuellen Lauf, ist das kein Beleg für "alles verschwunden"
        base = make_snapshot(listening=[sock(135)])
        curr = make_snapshot()
        del curr["network_connections"]
        cat = compute_diff(base, curr)["categories"]["listening"]
        self.assertTrue(cat["unavailable"])
        self.assertEqual(cat["reason"], "fehlt im aktuellen Lauf")
        self.assertEqual(cat["removed"], [])

    def test_established_connections_are_not_diffed(self):
        base = make_snapshot(listening=[sock(135)])
        curr = make_snapshot(listening=[sock(135)])
        # flüchtige aktive Verbindungen unterscheiden sich, dürfen aber egal sein
        base["network_connections"]["established"] = [sock(0, process="browser", pid=1)]
        curr["network_connections"]["established"] = [sock(0, process="other", pid=2)]
        result = compute_diff(base, curr)
        self.assertEqual(result["summary"]["total_added"], 0)
        self.assertEqual(result["summary"]["total_removed"], 0)

    def test_summary_aggregates_across_categories(self):
        base = make_snapshot(
            listening=[sock(135)],
            registry=[reg("R1")],
            processes=[proc("a.exe", "C:/a.exe")],
        )
        curr = make_snapshot(
            listening=[sock(135), sock(4444)],          # +1
            registry=[],                                 # -1
            processes=[proc("a.exe", "C:/a.exe"), proc("b.exe", "C:/b.exe")],  # +1
        )
        summary = compute_diff(base, curr)["summary"]
        self.assertEqual(summary["total_added"], 2)
        self.assertEqual(summary["total_removed"], 1)


class LoadBaselineTests(unittest.TestCase):
    """Regression 0.7: Schema-Prüfung und BOM-Toleranz beim Laden."""

    def _load(self, content: str, encoding: str = "utf-8"):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.json")
            with open(path, "w", encoding=encoding) as f:
                f.write(content)
            return load_baseline(path)

    def test_os_null_is_rejected(self):
        with self.assertRaises(ValueError):
            self._load('{"os": null}')

    def test_list_is_rejected(self):
        with self.assertRaises(ValueError):
            self._load("[]")

    def test_portscan_json_is_rejected(self):
        with self.assertRaises(ValueError):
            self._load('{"host": "127.0.0.1", "open_ports": []}')

    def test_invalid_json_is_value_error(self):
        with self.assertRaises(ValueError):
            self._load("{kaputt")

    def test_bom_is_accepted(self):
        data = self._load(json.dumps({"os": {"hostname": "H"}}), encoding="utf-8-sig")
        self.assertEqual(data["os"]["hostname"], "H")

    def test_compute_diff_tolerates_os_null_in_current(self):
        result = compute_diff({"os": {"hostname": "H"}}, {"os": None})
        self.assertIsNone(result["current_host"])


def with_meta(snap, schema=2, is_admin=True):
    snap["meta"] = {"schema": schema, "tool_version": "t", "created": "x", "is_admin": is_admin}
    return snap


def p_error(category, total, source="src"):
    return {"source": source, "error": "PermissionError", "msg": "", "category": category, "total": total}


class SchemaAndContextTests(unittest.TestCase):
    """Phase 1.6: alte Baselines / Rechtekontext."""

    def test_old_schema_marks_changed_categories_unavailable(self):
        base = make_snapshot(listening=[sock(135)], registry=[reg("A")],
                             services=[{"name": "S", "binpath": "C:/s.exe", "start_type": "automatic"}],
                             processes=[proc("a.exe", "C:/a.exe")])       # ohne meta = Schema 1
        curr = with_meta(make_snapshot(listening=[sock(135), sock(53, proto="UDP")],
                                       registry=[reg("A", hive="HKU", key_path="S-1-5-21-1\\k")],
                                       services=[{"name": "S", "binpath": "C:/s.exe", "start_type": "automatic"}],
                                       processes=[proc("a.exe", "C:/a.exe")]))
        result = compute_diff(base, curr)
        for cid in ("listening", "registry_run", "startup_folders", "scheduled_tasks"):
            self.assertTrue(result["categories"][cid]["unavailable"], cid)
            self.assertIn("Tool-Version", result["categories"][cid]["reason"])
        # unveränderte Kategorien bleiben vergleichbar
        self.assertFalse(result["categories"]["services"]["unavailable"])
        self.assertFalse(result["categories"]["processes"]["unavailable"])
        self.assertEqual(result["summary"], {"total_added": 0, "total_removed": 0})
        self.assertTrue(any("Tool-Versionen" in w for w in result["warnings"]))

    def test_same_schema_compares_everything(self):
        result = compute_diff(with_meta(make_snapshot()), with_meta(make_snapshot()))
        self.assertEqual(result["unavailable_categories"], [])
        self.assertEqual(result["warnings"], [])

    def test_admin_mismatch_warns(self):
        result = compute_diff(with_meta(make_snapshot(), is_admin=True),
                              with_meta(make_snapshot(), is_admin=False))
        self.assertTrue(any("Rechtekontext" in w for w in result["warnings"]))

    def test_unknown_admin_state_does_not_warn(self):
        result = compute_diff(with_meta(make_snapshot(), is_admin=None),
                              with_meta(make_snapshot(), is_admin=False))
        self.assertEqual(result["warnings"], [])


class CollectorErrorTests(unittest.TestCase):
    """Phase 1.6: total -> nicht vergleichbar, partiell -> unvollständig."""

    def test_total_error_makes_category_unavailable(self):
        base = make_snapshot(tasks=[task("T", "C:/t.exe")])
        curr = make_snapshot()
        curr["persistence"]["errors"] = [p_error("scheduled_tasks", True, "scheduled_tasks")]
        cat = compute_diff(base, curr)["categories"]["scheduled_tasks"]
        self.assertTrue(cat["unavailable"])
        self.assertIn("Aufzählung fehlgeschlagen", cat["reason"])
        self.assertEqual(cat["removed"], [])

    def test_partial_error_still_compares_but_flags(self):
        base = make_snapshot(registry=[reg("A")])
        curr = make_snapshot(registry=[reg("A"), reg("NEW")])
        curr["persistence"]["errors"] = [p_error("registry_run", False, "registry:HKU\\S-1-5-21-2")]
        result = compute_diff(base, curr)
        cat = result["categories"]["registry_run"]
        self.assertFalse(cat["unavailable"])
        self.assertTrue(cat["incomplete"])
        self.assertEqual([e["name"] for e in cat["added"]], ["NEW"])
        self.assertIn("Registry-Autostart", result["incomplete_categories"])

    def test_error_for_all_categories(self):
        curr = make_snapshot()
        curr["persistence"]["errors"] = [p_error("all", True, "persistence")]
        cats = compute_diff(make_snapshot(), curr)["categories"]
        self.assertTrue(all(cats[c]["unavailable"] for c in
                            ("registry_run", "startup_folders", "scheduled_tasks", "services", "drivers")))
        self.assertFalse(cats["processes"]["unavailable"])

    def test_network_access_denied_makes_listening_unavailable(self):
        curr = make_snapshot()
        curr["network_connections"]["errors"] = [p_error("listening", True, "net_connections")]
        self.assertTrue(compute_diff(make_snapshot(listening=[sock(80)]), curr)
                        ["categories"]["listening"]["unavailable"])

    def test_errors_without_category_are_ignored(self):
        base = make_snapshot(tasks=[task("T", "C:/t.exe")])
        base["persistence"]["errors"] = [{"source": "scheduled_tasks", "error": "x"}]  # Altformat
        cat = compute_diff(base, make_snapshot(tasks=[task("T", "C:/t.exe")]))["categories"]["scheduled_tasks"]
        self.assertFalse(cat["unavailable"])
        self.assertFalse(cat["incomplete"])


class IdentityExtensionTests(unittest.TestCase):
    """Phase 1.6: zusätzliche Identitätsmerkmale + unlesbare Einträge."""

    def test_task_state_change_is_visible(self):
        base = make_snapshot(tasks=[dict(task("T", "C:/t.exe"), state="Disabled")])
        curr = make_snapshot(tasks=[dict(task("T", "C:/t.exe"), state="Ready")])
        cat = compute_diff(base, curr)["categories"]["scheduled_tasks"]
        self.assertEqual((len(cat["added"]), len(cat["removed"])), (1, 1))

    def test_service_account_change_is_visible(self):
        svc = {"name": "S", "binpath": "C:/s.exe", "start_type": "automatic"}
        base = make_snapshot(services=[dict(svc, username="NT AUTHORITY\\LocalService")])
        curr = make_snapshot(services=[dict(svc, username="LocalSystem")])
        self.assertEqual(compute_diff(base, curr)["summary"]["total_added"], 1)

    def test_additional_task_action_is_visible(self):
        a1 = {"type": "exec", "execute": "C:/a.exe", "arguments": None, "class_id": None}
        a2 = {"type": "exec", "execute": "C:/evil.exe", "arguments": None, "class_id": None}
        base = make_snapshot(tasks=[dict(task("T", "C:/a.exe"), actions=[a1])])
        curr = make_snapshot(tasks=[dict(task("T", "C:/a.exe"), actions=[a1, a2])])
        self.assertEqual(compute_diff(base, curr)["summary"]["total_added"], 1)

    def test_task_without_actions_equals_single_exec_action(self):
        # Snapshot ohne `actions` (gleiches Schema, z. B. Fake-/Testdaten)
        a1 = {"type": "exec", "execute": "C:/a.exe", "arguments": None, "class_id": None}
        base = make_snapshot(tasks=[task("T", "C:/a.exe")])
        curr = make_snapshot(tasks=[dict(task("T", "C:/a.exe"), actions=[a1])])
        self.assertEqual(compute_diff(base, curr)["summary"], {"total_added": 0, "total_removed": 0})

    def test_udp_ephemeral_port_change_is_not_a_change(self):
        base = make_snapshot(listening=[sock(51000, proto="UDP", process="svchost.exe")])
        curr = make_snapshot(listening=[sock(62000, proto="UDP", process="svchost.exe")])
        self.assertEqual(compute_diff(base, curr)["summary"], {"total_added": 0, "total_removed": 0})

    def test_new_process_with_udp_socket_is_visible(self):
        base = make_snapshot(listening=[sock(51000, proto="UDP", process="svchost.exe")])
        curr = make_snapshot(listening=[sock(51000, proto="UDP", process="svchost.exe"),
                                        sock(55555, proto="UDP", process="beacon.exe")])
        added = compute_diff(base, curr)["categories"]["listening"]["added"]
        self.assertEqual([c["process"] for c in added], ["beacon.exe"])

    def test_fixed_udp_and_tcp_ports_stay_exact(self):
        base = make_snapshot(listening=[sock(53, proto="UDP"), sock(50000)])
        curr = make_snapshot(listening=[sock(54, proto="UDP"), sock(50001)])
        self.assertEqual(compute_diff(base, curr)["summary"], {"total_added": 2, "total_removed": 2})

    def test_new_driver_is_reported(self):
        base, curr = make_snapshot(), make_snapshot()
        curr["persistence"]["drivers"] = [{"name": "rootkit", "image_path": "C:/Temp/r.sys", "start": "boot"}]
        cat = compute_diff(base, curr)["categories"]["drivers"]
        self.assertEqual([d["name"] for d in cat["added"]], ["rootkit"])

    def test_baseline_without_drivers_is_unavailable_not_all_new(self):
        base, curr = make_snapshot(), make_snapshot()
        del base["persistence"]["drivers"]
        curr["persistence"]["drivers"] = [{"name": "d", "image_path": "x", "start": "boot"}]
        cat = compute_diff(base, curr)["categories"]["drivers"]
        self.assertTrue(cat["unavailable"])
        self.assertEqual(cat["added"], [])

    def test_unreadable_items_are_counted(self):
        base = make_snapshot(processes=[proc("a.exe", "C:/a.exe"), "kaputt", {"name": ["liste"], "exe": "x"}])
        cat = compute_diff(base, make_snapshot(processes=[proc("a.exe", "C:/a.exe")]))["categories"]["processes"]
        self.assertEqual(cat["skipped"], 2)
        self.assertEqual(cat["removed"], [])


if __name__ == "__main__":
    unittest.main()
