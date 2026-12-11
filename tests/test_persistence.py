r"""
Tests für collectors.persistence._looks_suspicious().

Anders als die Prozess-Heuristik normalisiert diese Funktion die Slashes NICHT
(sie arbeitet auf rohen Befehls-Strings aus Registry/Tasks/Diensten, die Quotes
und Argumente enthalten können) und prüft daher beide Slash-Varianten (\temp\
und /temp/ usw.) sowie die Env-Var-Form %temp%/%tmp% für den Fall, dass die
Umgebungsvariable selbst der Temp-Ordner ist. None/leer -> False.
"""

import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import psutil

from collectors import persistence
from collectors.persistence import _assess_winlogon, _collect_scheduled_tasks, _looks_suspicious


class SuspiciousTests(unittest.TestCase):
    def test_windows_temp(self):
        self.assertTrue(_looks_suspicious(r"C:\Windows\Temp\evil.exe"))

    def test_windows_downloads(self):
        self.assertTrue(_looks_suspicious(r"C:\Users\x\Downloads\setup.exe"))

    def test_posix_tmp(self):
        self.assertTrue(_looks_suspicious("/tmp/payload"))

    def test_posix_temp(self):
        self.assertTrue(_looks_suspicious("/temp/payload"))

    def test_case_insensitive(self):
        self.assertTrue(_looks_suspicious(r"C:\TEMP\x.exe"))

    def test_command_with_quotes_and_args(self):
        self.assertTrue(_looks_suspicious(r'"C:\Users\me\Downloads\a.exe" --silent'))

    def test_env_var_prefix_with_literal_marker_folder(self):
        # Env-Var-Prefix ist ok, solange der Marker-Ordner echte Slashes hat
        self.assertTrue(_looks_suspicious(r"%USERPROFILE%\Downloads\evil.exe"))

    def test_env_var_temp_is_detected(self):
        # %TEMP% als Temp-Ordner selbst -> via %temp%-Marker erkannt
        self.assertTrue(_looks_suspicious(r"%TEMP%\evil.exe"))

    def test_env_var_tmp_is_detected(self):
        self.assertTrue(_looks_suspicious(r"%TMP%\evil.exe"))


class NotSuspiciousTests(unittest.TestCase):
    def test_none(self):
        self.assertFalse(_looks_suspicious(None))

    def test_empty_string(self):
        self.assertFalse(_looks_suspicious(""))

    def test_program_files(self):
        self.assertFalse(_looks_suspicious(r"C:\Program Files\App\app.exe"))

    def test_windows_dir(self):
        self.assertFalse(_looks_suspicious(r"%windir%\system32\SecurityHealthSystray.exe"))


def _completed(stdout, returncode=0, stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _ps_task(name, actions, path="\\", state="Ready"):
    """Ein Task in der Form, die das PowerShell-Skript des Collectors liefert."""
    return {"Name": name, "Path": path, "State": state, "Author": None, "Actions": actions}


def _exec(execute, arguments=None):
    return {"Execute": execute, "Arguments": arguments, "ClassId": None, "Data": None}


def _com(class_id, data=None):
    return {"Execute": None, "Arguments": None, "ClassId": class_id, "Data": data}


class ScheduledTaskParsingTests(unittest.TestCase):
    """Regression (Phase 0.1): Dekodierfehler/leere Ausgabe dürfen nicht crashen."""

    def test_stdout_none_does_not_crash(self):
        # subprocess liefert stdout=None, wenn das Dekodieren im Reader-Thread
        # scheitert -> vorher AttributeError außerhalb des try.
        errors = []
        with mock.patch("collectors.persistence.subprocess.run", return_value=_completed(None)):
            self.assertEqual(_collect_scheduled_tasks(errors), [])
        self.assertEqual(errors, [])

    def test_requests_utf8_decoding(self):
        with mock.patch("collectors.persistence.subprocess.run", return_value=_completed("")) as run:
            _collect_scheduled_tasks([])
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertIn("OutputEncoding", run.call_args.args[0][-1])
        self.assertIn("-Depth 4", run.call_args.args[0][-1])

    def test_umlaut_and_bom_are_parsed(self):
        out = "\ufeff" + json.dumps(_ps_task("Überwachung", [_exec("C:\\x.exe")]), ensure_ascii=False)
        with mock.patch("collectors.persistence.subprocess.run", return_value=_completed(out)):
            tasks = _collect_scheduled_tasks([])
        self.assertEqual([t["name"] for t in tasks], ["Überwachung"])

    # --- Phase 6.4: Form der ConvertTo-Json-Ausgabe -----------------------

    def _parse(self, stdout, errors=None, returncode=0, stderr=""):
        completed = _completed(stdout, returncode, stderr)
        with mock.patch("collectors.persistence.subprocess.run", return_value=completed):
            return _collect_scheduled_tasks(errors if errors is not None else [])

    def test_single_object_and_list_give_same_result(self):
        # ConvertTo-Json liefert bei genau einem Task ein Objekt statt einer Liste
        task = _ps_task("A", [_exec("C:\\a.exe", "-q")])
        self.assertEqual(self._parse(json.dumps(task)), self._parse(json.dumps([task])))

    def test_single_action_object_is_accepted(self):
        task = _ps_task("A", _exec("C:\\a.exe"))   # Actions als Objekt statt Liste
        self.assertEqual(self._parse(json.dumps(task))[0]["actions"][0]["execute"], "C:\\a.exe")

    def test_fields_and_flags(self):
        out = json.dumps([
            _ps_task("Evil", [_exec("C:\\Users\\x\\Downloads\\e.exe")]),
            _ps_task("Defrag", [_com("{0000}")], path="\\Microsoft\\Windows\\Defrag\\", state="Disabled"),
        ])
        evil, defrag = self._parse(out)
        self.assertEqual(set(evil), {"name", "path", "state", "author", "execute",
                                     "arguments", "execute_resolved", "actions",
                                     "is_microsoft", "suspicious", "suspicion_level",
                                     "suspicious_reason"})
        self.assertTrue(evil["suspicious"])
        self.assertEqual(evil["suspicious_reason"], "Pfad in Downloads")
        self.assertFalse(evil["is_microsoft"])
        self.assertTrue(defrag["is_microsoft"])
        self.assertFalse(defrag["suspicious"])   # ComHandler, kein Pfad
        self.assertEqual(defrag["state"], "Disabled")

    def test_invalid_json_is_total_error(self):
        errors = []
        self.assertEqual(self._parse("{kaputt", errors), [])
        self.assertEqual(errors[0]["source"], "scheduled_tasks")
        self.assertEqual(errors[0]["error"], "JSONDecodeError")
        self.assertEqual((errors[0]["category"], errors[0]["total"]), ("scheduled_tasks", True))

    def test_powershell_failure_is_total_error(self):
        errors = []
        err = subprocess.TimeoutExpired("powershell", 60)
        with mock.patch("collectors.persistence.subprocess.run", side_effect=err):
            self.assertEqual(_collect_scheduled_tasks(errors), [])
        self.assertEqual(errors[0]["error"], "TimeoutExpired")
        self.assertTrue(errors[0]["total"])

    # --- Phase 1.1/1.7: alle Aktionen, aufgelöste Pfade, stderr --------------

    def test_all_actions_and_com_handler_are_kept(self):
        task = _ps_task("Multi", [_com("{CLSID}", "/x"), _exec("C:\\a.exe", "-1"), _exec("C:\\b.exe")])
        t = self._parse(json.dumps(task))[0]
        self.assertEqual([a["type"] for a in t["actions"]], ["com", "exec", "exec"])
        self.assertEqual(t["actions"][0]["class_id"], "{CLSID}")
        # Kurzform = erste *Exec*-Aktion
        self.assertEqual((t["execute"], t["arguments"]), ("C:\\a.exe", "-1"))

    def test_second_action_can_make_task_suspicious(self):
        task = _ps_task("Hidden", [_exec("C:\\Windows\\x.exe"), _exec("C:\\Temp\\evil.exe")])
        self.assertTrue(self._parse(json.dumps(task))[0]["suspicious"])

    def test_execute_is_resolved(self):
        task = _ps_task("Env", [_exec('"%SYSINFO_TEST_DIR%\\tool.exe"')])
        with mock.patch.dict(os.environ, {"SYSINFO_TEST_DIR": "C:\\Tools"}):
            t = self._parse(json.dumps(task))[0]
        self.assertEqual(t["execute_resolved"], "C:\\Tools\\tool.exe")
        self.assertEqual(t["actions"][0]["execute_resolved"], "C:\\Tools\\tool.exe")

    def test_script_in_downloads_via_powershell_argument(self):
        task = _ps_task("Ps", [_exec("powershell.exe", "-File C:\\Users\\x\\Downloads\\a.ps1")])
        self.assertTrue(self._parse(json.dumps(task))[0]["suspicious"])

    def test_document_argument_of_normal_program_is_only_low(self):
        task = _ps_task("Np", [_exec("notepad.exe", "C:\\Users\\x\\Downloads\\readme.txt")])
        t = self._parse(json.dumps(task))[0]
        self.assertFalse(t["suspicious"])
        self.assertEqual(t["suspicion_level"], "low")

    def test_stderr_with_output_is_partial_error(self):
        errors = []
        tasks = self._parse(json.dumps([_ps_task("A", [_exec("C:\\a.exe")])]), errors,
                            returncode=1, stderr="Zugriff verweigert\n")
        self.assertEqual(len(tasks), 1)
        self.assertEqual((errors[0]["category"], errors[0]["total"]), ("scheduled_tasks", False))

    def test_nonzero_exit_without_output_is_total_error(self):
        errors = []
        self.assertEqual(self._parse("", errors, returncode=1, stderr="kaputt"), [])
        self.assertTrue(errors[0]["total"])


class WinlogonTests(unittest.TestCase):
    """Phase 1.7: Shell/Userinit existieren immer -> nur Abweichungen melden."""

    def _entry(self, name, command):
        return {"name": name, "command": command}

    def test_defaults_are_not_suspicious(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\WINDOWS"}):
            self.assertEqual(_assess_winlogon(self._entry("Shell", "explorer.exe"))[0], None)
            self.assertEqual(_assess_winlogon(self._entry("Userinit", r"C:\Windows\system32\userinit.exe,"))[0], None)
            self.assertEqual(_assess_winlogon(self._entry("Userinit", r"%SystemRoot%\system32\userinit.exe"))[0], None)

    def test_appended_program_is_flagged(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\WINDOWS"}):
            level, reason = _assess_winlogon(self._entry("Userinit", r"C:\Windows\system32\userinit.exe,C:\x\evil.exe,"))
        self.assertEqual(level, "high")
        self.assertIn("Userinit", reason)

    def test_replaced_shell_is_flagged(self):
        self.assertEqual(_assess_winlogon(self._entry("Shell", r"explorer.exe, C:\x\evil.exe"))[0], "high")


@unittest.skipIf(persistence.winreg is None, "nur unter Windows")
class RegistryRunTests(unittest.TestCase):
    """Phase 1.7: HKU je geladenem Benutzer statt HKCU (falsches Profil nach Elevation)."""

    def _fake_read(self, hive, hive_name, subkey, key_path, kind, user, sid, errors, only=None):
        if kind == "run" and subkey.endswith("CurrentVersion\\Run"):
            return [{"hive": hive_name, "key_path": key_path, "name": f"Entry-{sid or hive_name}",
                     "command": r"C:\Users\x\Downloads\a.exe", "kind": kind, "user": user, "sid": sid}]
        return []

    def _run(self, sids):
        with mock.patch.object(persistence, "_read_values", side_effect=self._fake_read), \
             mock.patch.object(persistence, "_profiles", return_value=[("S-1-5-21-1", "alice", "C:\\Users\\alice")]), \
             mock.patch.object(persistence, "_loaded_user_sids", return_value=sids), \
             mock.patch.object(persistence, "_collect_ifeo", return_value=[]):
            return persistence._collect_registry_run([])

    def test_each_loaded_user_hive_with_name(self):
        entries = self._run(["S-1-5-21-1", "S-1-5-21-2"])
        users = {(e["hive"], e["sid"], e["user"]) for e in entries}
        self.assertEqual(users, {("HKLM", None, None), ("HKU", "S-1-5-21-1", "alice"), ("HKU", "S-1-5-21-2", None)})
        self.assertTrue(all(e["suspicious"] for e in entries))
        self.assertEqual(entries[0]["suspicious_reason"], "Pfad in Downloads")

    def test_fallback_to_hkcu_if_hku_unreadable(self):
        hives = {e["hive"] for e in self._run(None)}
        self.assertEqual(hives, {"HKLM", "HKCU"})


class StartupFolderTests(unittest.TestCase):
    """Phase 1.7: .lnk-Ziel statt .lnk-Pfad prüfen; Programme direkt im Ordner markieren."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for name in ("desktop.ini", "evil.exe", "Good.lnk", "Bad.lnk", "notes.txt"):
            with open(os.path.join(self.tmp.name, name), "w") as f:
                f.write("x")

    def _collect(self, folders, errors=None):
        resolved = {
            os.path.join(self.tmp.name, "Good.lnk"): (r"C:\Program Files\App\app.exe", "/tray"),
            os.path.join(self.tmp.name, "Bad.lnk"): (r"C:\Users\x\AppData\Local\Temp\drop.exe", None),
        }
        with mock.patch.object(persistence, "_startup_folders", return_value=folders), \
             mock.patch.object(persistence, "_resolve_lnks", return_value=resolved), \
             mock.patch.object(persistence.platform, "system", return_value="Windows"):
            return persistence._collect_startup_folders(errors if errors is not None else [])

    def test_entries_and_flags(self):
        entries = {e["entry"]: e for e in self._collect([("user", "alice", self.tmp.name)])}
        self.assertNotIn("desktop.ini", entries)
        self.assertEqual(entries["Good.lnk"]["target"], r"C:\Program Files\App\app.exe")
        self.assertEqual(entries["Good.lnk"]["arguments"], "/tray")
        self.assertFalse(entries["Good.lnk"]["suspicious"])
        self.assertTrue(entries["Bad.lnk"]["suspicious"])
        self.assertTrue(entries["evil.exe"]["suspicious"])
        self.assertIn("direkt im Autostart-Ordner", entries["evil.exe"]["suspicious_reason"])
        self.assertFalse(entries["notes.txt"]["suspicious"])
        self.assertEqual(entries["evil.exe"]["user"], "alice")

    def test_unreadable_profile_is_partial_error_missing_is_ignored(self):
        errors = []
        missing = os.path.join(self.tmp.name, "gibt-es-nicht")
        with mock.patch.object(persistence.os, "scandir", side_effect=[PermissionError("verweigert"),
                                                                        FileNotFoundError()]):
            self.assertEqual(self._collect([("user", "bob", "X"), ("user", "carol", missing)], errors), [])
        self.assertEqual(len(errors), 1)
        self.assertEqual((errors[0]["category"], errors[0]["total"]), ("startup_folders", False))


class _FakeService:
    def __init__(self, name, start="automatic", broken=()):
        self._name, self._start, self._broken = name, start, broken

    def name(self):
        return self._name

    def start_type(self):
        return self._start

    def _get(self, field, value):
        if field in self._broken:
            raise OSError("kaputt")
        return value

    def display_name(self):
        return self._get("display_name", f"{self._name} Dienst")

    def binpath(self):
        return self._get("binpath", rf"C:\Temp\{self._name}.exe")

    def username(self):
        return self._get("username", "LocalSystem")

    def status(self):
        return self._get("status", "running")


@unittest.skipUnless(hasattr(psutil, "win_service_iter"), "nur unter Windows")
class ServiceTests(unittest.TestCase):
    """Phase 1.7: Felder einzeln – ein kaputtes Feld lässt den Dienst nicht verschwinden."""

    def test_broken_field_keeps_service_and_reports(self):
        services = [_FakeService("ok"), _FakeService("half", broken=("display_name",)),
                    _FakeService("manual", start="manual")]
        errors = []
        with mock.patch.object(persistence.psutil, "win_service_iter", return_value=services):
            result = persistence._collect_autostart_services(errors)
        self.assertEqual([s["name"] for s in result], ["ok", "half"])
        self.assertIsNone(result[1]["display_name"])
        self.assertTrue(result[1]["suspicious"])
        self.assertEqual(errors[0]["source"], "service:half")
        self.assertFalse(errors[0]["total"])

    def test_iteration_failure_is_total(self):
        errors = []
        with mock.patch.object(persistence.psutil, "win_service_iter", side_effect=OSError("SCM")):
            self.assertEqual(persistence._collect_autostart_services(errors), [])
        self.assertTrue(errors[0]["total"])


class NonWindowsTests(unittest.TestCase):
    def test_unsupported_shape(self):
        with mock.patch.object(persistence.platform, "system", return_value="Linux"):
            p = persistence.get_persistence()
        self.assertFalse(p["supported"])
        self.assertEqual(p["drivers"], [])
        self.assertEqual((p["errors"][0]["category"], p["errors"][0]["total"]), ("all", True))


if __name__ == "__main__":
    unittest.main()
