"""
Tests für collectors.processes._is_path_suspicious().

Die Funktion erwartet einen nicht-leeren Pfad-String (der None-Fall wird vom
Aufrufer in analyze_processes() separat behandelt). Sie normalisiert über
Path.as_posix() auf Forward-Slashes und prüft case-insensitiv auf die Marker
/temp/, /tmp/, /downloads/ – jeweils mit umschließenden Slashes, damit Ordner
wie "Temperature" oder "Downloads2" nicht fälschlich anschlagen.
"""

import unittest

from collectors.processes import _is_path_suspicious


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


if __name__ == "__main__":
    unittest.main()
