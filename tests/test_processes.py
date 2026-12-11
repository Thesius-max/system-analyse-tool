"""
Tests für collectors.processes (_is_path_suspicious() und analyze_processes()).

Die Funktion erwartet einen nicht-leeren Pfad-String (der None-Fall wird vom
Aufrufer in analyze_processes() separat behandelt). Sie normalisiert über
Path.as_posix() auf Forward-Slashes und prüft case-insensitiv auf die Marker
/temp/, /tmp/, /downloads/ – jeweils mit umschließenden Slashes, damit Ordner
wie "Temperature" oder "Downloads2" nicht fälschlich anschlagen.
"""

import unittest
from unittest import mock

from collectors.processes import _is_path_suspicious, analyze_processes


class SuspiciousPathTests(unittest.TestCase):
    def test_windows_temp_path(self):
        self.assertTrue(_is_path_suspicious(r"C:\Windows\Temp\evil.exe"))

    def test_windows_downloads_path(self):
        self.assertTrue(_is_path_suspicious(r"C:\Users\me\Downloads\setup.exe"))

    def test_posix_tmp_path(self):
        self.assertTrue(_is_path_suspicious("/tmp/payload"))

    def test_var_tmp_path(self):
        self.assertTrue(_is_path_suspicious("/var/tmp/payload"))

    def test_case_insensitive(self):
        self.assertTrue(_is_path_suspicious(r"C:\TEMP\X.EXE"))

    def test_mixed_separators_are_normalised(self):
        self.assertTrue(_is_path_suspicious("C:/Users/x/Downloads\\a.exe"))


class LegitPathTests(unittest.TestCase):
    def test_system32_is_not_suspicious(self):
        self.assertFalse(_is_path_suspicious(r"C:\Windows\System32\svchost.exe"))

    def test_program_files_is_not_suspicious(self):
        self.assertFalse(_is_path_suspicious(r"C:\Program Files\App\app.exe"))

    def test_empty_string_is_not_suspicious(self):
        # Path("").as_posix() -> "." -> kein Marker
        self.assertFalse(_is_path_suspicious(""))


class PrecisionTests(unittest.TestCase):
    """Die umschließenden Slashes verhindern Teilwort-Treffer."""

    def test_temperature_folder_is_not_flagged(self):
        self.assertFalse(_is_path_suspicious(r"C:\Temperature\app.exe"))

    def test_downloads2_folder_is_not_flagged(self):
        self.assertFalse(_is_path_suspicious(r"C:\Downloads2\app.exe"))


class _FakeProc:
    """Minimaler psutil.Process-Ersatz: process_iter(attrs) befüllt .info."""

    def __init__(self, pid, name, exe):
        self.pid = pid
        self.info = {"pid": pid, "name": name, "exe": exe, "username": None, "cmdline": None}


class AnalyzeProcessesTests(unittest.TestCase):
    """
    Phase 6.3: Kernregeln aus CLAUDE.md am echten analyze_processes().

    psutil.process_iter(attrs) fängt AccessDenied je Attribut selbst ab und
    setzt den Wert auf None – ein nicht lesbarer Pfad kommt also als exe=None an.
    """

    PROCS = [
        _FakeProc(0, "System Idle Process", None),
        _FakeProc(4, "System", None),
        _FakeProc(100, "lsass.exe", None),                          # AccessDenied
        _FakeProc(200, "evil.exe", r"C:\Users\x\AppData\Local\Temp\evil.exe"),
        _FakeProc(300, "explorer.exe", r"C:\Windows\explorer.exe"),
    ]

    def _analyze(self, system="Windows", procs=None):
        with mock.patch("collectors.processes.platform.system", return_value=system), \
             mock.patch("collectors.processes.psutil.process_iter", return_value=procs or self.PROCS):
            return analyze_processes()

    def test_exe_none_is_unknown_not_suspicious(self):
        result = self._analyze()
        self.assertIn(100, [p["pid"] for p in result["unknown"]])
        self.assertNotIn(100, [p["pid"] for p in result["suspicious"]])

    def test_temp_exe_is_suspicious(self):
        result = self._analyze()
        self.assertEqual([p["pid"] for p in result["suspicious"]], [200])

    def test_windows_kernel_pids_are_excluded(self):
        result = self._analyze()
        flagged = {p["pid"] for p in result["unknown"] + result["suspicious"]}
        self.assertFalse(flagged & {0, 4})
        # ... werden aber weiterhin gezählt und aufgelistet
        self.assertEqual(result["summary"]["total_processes"], 5)

    def test_pid_4_is_not_excluded_outside_windows(self):
        result = self._analyze(system="Linux", procs=[_FakeProc(4, "kworker", None)])
        self.assertEqual([p["pid"] for p in result["unknown"]], [4])

    def test_summary_counts(self):
        s = self._analyze()["summary"]
        self.assertEqual((s["suspicious_count"], s["unknown_count"]), (1, 1))

    def test_requests_expected_attrs(self):
        with mock.patch("collectors.processes.psutil.process_iter", return_value=[]) as it:
            analyze_processes()
        self.assertEqual(set(it.call_args.args[0]), {"pid", "name", "exe", "username", "cmdline"})

    # --- Phase 1.8: gemeinsame Heuristik inkl. cmdline -----------------------

    def _with_cmdline(self, name, exe, cmdline):
        p = _FakeProc(500, name, exe)
        p.info["cmdline"] = cmdline
        return p

    def test_script_host_with_downloads_argument_is_suspicious(self):
        ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        result = self._analyze(procs=[self._with_cmdline("powershell.exe", ps,
                                                          [ps, "-File", r"C:\Users\x\Downloads\a.ps1"])])
        self.assertEqual([p["pid"] for p in result["suspicious"]], [500])
        self.assertEqual(result["suspicious"][0]["suspicious_reason"], "Argument: Pfad in Downloads")

    def test_opened_document_is_only_low(self):
        np = r"C:\Windows\notepad.exe"
        result = self._analyze(procs=[self._with_cmdline("notepad.exe", np,
                                                          [np, r"C:\Users\x\Downloads\readme.txt"])])
        self.assertEqual(result["suspicious"], [])
        self.assertEqual(result["summary"]["low_suspicion_count"], 1)

    def test_exe_none_gets_no_rating(self):
        result = self._analyze(procs=[_FakeProc(100, "lsass.exe", None)])
        self.assertIsNone(result["all"][0]["suspicion_level"])


if __name__ == "__main__":
    unittest.main()
