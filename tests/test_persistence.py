r"""
Tests für collectors.persistence._looks_suspicious().

Anders als die Prozess-Heuristik normalisiert diese Funktion die Slashes NICHT
(sie arbeitet auf rohen Befehls-Strings aus Registry/Tasks/Diensten, die Quotes
und Argumente enthalten können) und prüft daher beide Slash-Varianten (\temp\
und /temp/ usw.) sowie die Env-Var-Form %temp%/%tmp% für den Fall, dass die
Umgebungsvariable selbst der Temp-Ordner ist. None/leer -> False.
"""

import json
import subprocess
import unittest
from unittest import mock

from collectors.persistence import _collect_scheduled_tasks, _looks_suspicious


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


def _completed(stdout):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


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

    def test_umlaut_and_bom_are_parsed(self):
        out = '\ufeff{"Name":"Überwachung","Path":"\\\\","State":"Ready","Execute":"C:\\\\x.exe"}'
        with mock.patch("collectors.persistence.subprocess.run", return_value=_completed(out)):
            tasks = _collect_scheduled_tasks([])
        self.assertEqual([t["name"] for t in tasks], ["Überwachung"])

    # --- Phase 6.4: Form der ConvertTo-Json-Ausgabe -----------------------

    def _parse(self, stdout, errors=None):
        with mock.patch("collectors.persistence.subprocess.run", return_value=_completed(stdout)):
            return _collect_scheduled_tasks(errors if errors is not None else [])

    def test_single_object_and_list_give_same_result(self):
        # ConvertTo-Json liefert bei genau einem Task ein Objekt statt einer Liste
        task = {"Name": "A", "Path": "\\", "State": "Ready", "Author": "x",
                "Execute": "C:\\a.exe", "Arguments": "-q"}
        self.assertEqual(self._parse(json.dumps(task)), self._parse(json.dumps([task])))

    def test_fields_and_flags(self):
        out = json.dumps([
            {"Name": "Evil", "Path": "\\", "State": "Ready", "Author": None,
             "Execute": "C:\\Users\\x\\Downloads\\e.exe", "Arguments": None},
            {"Name": "Defrag", "Path": "\\Microsoft\\Windows\\Defrag\\", "State": "Disabled",
             "Author": None, "Execute": None, "Arguments": None},
        ])
        evil, defrag = self._parse(out)
        self.assertEqual(set(evil), {"name", "path", "state", "author", "execute",
                                     "arguments", "is_microsoft", "suspicious"})
        self.assertTrue(evil["suspicious"])
        self.assertFalse(evil["is_microsoft"])
        self.assertTrue(defrag["is_microsoft"])
        self.assertFalse(defrag["suspicious"])   # execute=None (z. B. ComHandler)
        self.assertEqual(defrag["state"], "Disabled")

    def test_invalid_json_is_reported(self):
        errors = []
        self.assertEqual(self._parse("{kaputt", errors), [])
        self.assertEqual(errors[0]["source"], "scheduled_tasks")
        self.assertEqual(errors[0]["error"], "JSONDecodeError")

    def test_powershell_failure_is_reported(self):
        errors = []
        err = subprocess.CalledProcessError(1, "powershell")
        with mock.patch("collectors.persistence.subprocess.run", side_effect=err):
            self.assertEqual(_collect_scheduled_tasks(errors), [])
        self.assertEqual(errors[0]["error"], "CalledProcessError")


if __name__ == "__main__":
    unittest.main()
