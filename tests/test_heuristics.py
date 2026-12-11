r"""
Tests für collectors._heuristics (Phase 1.8).

Die gemeinsame Heuristik ersetzt zwei abweichende Implementierungen. Die
alten Tests (test_processes / test_persistence) laufen unverändert über die
Wrapper weiter; hier werden Stufen, Gründe und die Argument-Regel geprüft.
"""

import unittest

from collectors._heuristics import HIGH, LOW, annotate, assess, assess_command, combine


class AssessTests(unittest.TestCase):
    def test_high_locations_with_reason(self):
        self.assertEqual(assess(r"C:\Users\x\AppData\Local\Temp\a.exe"), (HIGH, "Pfad in Temp-Ordner"))
        self.assertEqual(assess(r"C:\Users\x\Downloads\a.exe"), (HIGH, "Pfad in Downloads"))
        self.assertEqual(assess(r"%TEMP%\a.exe"), (HIGH, "Pfad in Temp-Ordner"))

    def test_low_locations(self):
        for path, reason in [
            (r"C:\ProgramData\x\a.exe", "Pfad in ProgramData"),
            (r"C:\Users\Public\a.exe", "Pfad in Users\\Public"),
            (r"C:\Users\x\AppData\Roaming\a.exe", "Pfad in AppData\\Roaming"),
            (r"C:\$Recycle.Bin\S-1\a.exe", "Pfad im Papierkorb"),
            (r"%APPDATA%\a.exe", "Pfad in AppData\\Roaming"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(assess(path), (LOW, reason))

    def test_high_wins_over_low(self):
        # Temp unterhalb von ProgramData -> high
        self.assertEqual(assess(r"C:\ProgramData\Temp\a.exe")[0], HIGH)

    def test_clean_and_empty(self):
        self.assertEqual(assess(r"C:\Windows\System32\svchost.exe"), (None, None))
        self.assertEqual(assess(None), (None, None))
        self.assertEqual(assess(""), (None, None))

    def test_posix_and_mixed_separators(self):
        self.assertEqual(assess("/tmp/x")[0], HIGH)
        self.assertEqual(assess("C:/Users/x/Downloads\\a.exe")[0], HIGH)


class AssessCommandTests(unittest.TestCase):
    def test_executable_counts_fully(self):
        self.assertEqual(assess_command(r"C:\Temp\a.exe", None)[0], HIGH)

    def test_argument_counts_fully_for_script_host(self):
        level, reason = assess_command("powershell.exe", r"-File C:\Users\x\Downloads\a.ps1")
        self.assertEqual(level, HIGH)
        self.assertEqual(reason, "Argument: Pfad in Downloads")

    def test_script_host_with_full_path_and_quotes(self):
        level, _ = assess_command(r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"',
                                  r"-File C:\Temp\a.ps1")
        self.assertEqual(level, HIGH)

    def test_argument_only_low_for_normal_program(self):
        level, _ = assess_command(r"C:\Windows\notepad.exe", r"C:\Users\x\Downloads\readme.txt")
        self.assertEqual(level, LOW)

    def test_executable_reason_preferred_when_equal(self):
        self.assertEqual(assess_command(r"C:\Temp\a.exe", r"C:\Temp\b"), (HIGH, "Pfad in Temp-Ordner"))


class CombineAnnotateTests(unittest.TestCase):
    def test_combine_takes_highest(self):
        self.assertEqual(combine([(None, None), (LOW, "l"), (HIGH, "h"), (LOW, "l2")]), (HIGH, "h"))
        self.assertEqual(combine([]), (None, None))

    def test_annotate_only_high_is_suspicious(self):
        self.assertTrue(annotate({}, (HIGH, "h"))["suspicious"])
        low = annotate({}, (LOW, "l"))
        self.assertFalse(low["suspicious"])
        self.assertEqual((low["suspicion_level"], low["suspicious_reason"]), (LOW, "l"))


if __name__ == "__main__":
    unittest.main()
