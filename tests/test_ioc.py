"""
Tests für ioc.py (Klassifizierung, Laden, Abgleich).

Stdlib-unittest. IP- und Dateiname-Treffer laufen über synthetische Snapshots
ohne echte Dateien; der Hash-Treffer nutzt eine temporäre Datei mit bekanntem
SHA256.
"""

import hashlib
import os
import tempfile
import unittest
from unittest import mock

from ioc import _classify, load_iocs, match_iocs


def snapshot(processes=None, tasks=None, connections=None):
    return {
        "processes": {"all": processes or []},
        "persistence": {"scheduled_tasks": tasks or []},
        "network_connections": {"all": connections or []},
    }


def proc(name, exe, pid=1):
    return {"name": name, "exe": exe, "pid": pid}


def conn(remote_address, remote_port=443, process="x.exe", pid=1, proto="TCP"):
    return {
        "remote_address": remote_address,
        "remote_port": remote_port,
        "process": process,
        "pid": pid,
        "proto": proto,
    }


class ClassifyTests(unittest.TestCase):
    def test_sha256(self):
        self.assertEqual(_classify("a" * 64), ("sha256", "a" * 64))

    def test_md5(self):
        self.assertEqual(_classify("B" * 32), ("md5", "b" * 32))

    def test_ipv4(self):
        self.assertEqual(_classify("192.168.0.1"), ("ip", "192.168.0.1"))

    def test_ipv6_is_normalised(self):
        self.assertEqual(_classify("2001:db8::0:1"), ("ip", "2001:db8::1"))

    def test_filename_lowercased(self):
        self.assertEqual(_classify("Mimikatz.EXE"), ("filename", "mimikatz.exe"))

    def test_sha1_is_unrecognized_not_filename(self):
        # Phase 1.3 (bewusste Änderung): 40 Hex (SHA1) wurde früher still zum
        # Dateinamen-IOC und matchte nie -> jetzt als nicht erkannt gemeldet
        self.assertEqual(_classify("a" * 40), ("unrecognized", "a" * 40))


class LoadTests(unittest.TestCase):
    def test_load_parses_and_ignores_comments(self):
        content = (
            "# Kommentarzeile\n"
            "\n"
            f"{'a' * 64}\n"
            "185.220.101.1   # inline-Kommentar\n"
            "evil.exe\n"
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "iocs.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            iocs = load_iocs(path)

        self.assertEqual(iocs["sha256"], {"a" * 64})
        self.assertEqual(iocs["ip"], {"185.220.101.1"})
        self.assertEqual(iocs["filename"], {"evil.exe"})
        self.assertEqual(iocs["md5"], set())

    def test_bom_does_not_swallow_first_ioc(self):
        # Regression 0.7: Notepad/PowerShell schreiben ein BOM; mit "utf-8"
        # wurde daraus "﻿evil.exe" und der IOC matchte nie.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "iocs.txt")
            with open(path, "w", encoding="utf-8-sig") as f:
                f.write("evil.exe\n")
            iocs = load_iocs(path)
        self.assertEqual(iocs["filename"], {"evil.exe"})

    def test_non_utf8_raises_value_error(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "iocs.txt")
            with open(path, "wb") as f:
                f.write(b"evil\xff.exe\n")
            with self.assertRaises(ValueError):
                load_iocs(path)


class MatchTests(unittest.TestCase):
    def test_ip_match(self):
        snap = snapshot(connections=[conn("185.220.101.1"), conn("8.8.8.8")])
        iocs = {"sha256": set(), "md5": set(), "ip": {"185.220.101.1"}, "filename": set()}
        result = match_iocs(snap, iocs)
        self.assertEqual(result["summary"]["total_matches"], 1)
        self.assertEqual(result["matches"][0]["type"], "ip")
        self.assertEqual(result["matches"][0]["ioc"], "185.220.101.1")

    def test_filename_match_is_case_insensitive(self):
        snap = snapshot(processes=[proc("EVIL.exe", r"C:\Temp\EVIL.exe")])
        iocs = {"sha256": set(), "md5": set(), "ip": set(), "filename": {"evil.exe"}}
        result = match_iocs(snap, iocs)
        self.assertEqual([m["type"] for m in result["matches"]], ["filename"])

    def test_no_hash_iocs_means_no_hashing(self):
        # Echte, existierende Datei: ohne Hash-IOCs darf trotzdem nicht gehasht
        # werden (vorher wurde ein nicht existierender Pfad geprüft – der Test
        # bewies damit nichts).
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.exe")
            with open(path, "wb") as f:
                f.write(b"content")
            snap = snapshot(processes=[proc("a.exe", path)])
            iocs = {"sha256": set(), "md5": set(), "ip": set(), "filename": set()}
            with mock.patch("ioc._hash_file") as hash_file:
                result = match_iocs(snap, iocs)
            hash_file.assert_not_called()
        self.assertEqual(result["summary"]["files_hashed"], 0)
        self.assertEqual(result["summary"]["total_matches"], 0)

    def test_sha256_match_on_real_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sample.exe")
            with open(path, "wb") as f:
                f.write(b"hello world")
            digest = hashlib.sha256(b"hello world").hexdigest()

            snap = snapshot(processes=[proc("sample.exe", path)])
            iocs = {"sha256": {digest}, "md5": set(), "ip": set(), "filename": set()}
            result = match_iocs(snap, iocs)

        self.assertEqual(result["summary"]["files_hashed"], 1)
        self.assertEqual(result["summary"]["total_matches"], 1)
        self.assertEqual(result["matches"][0]["type"], "sha256")
        self.assertEqual(result["matches"][0]["ioc"], digest)

    def test_sha256_no_match_for_other_content(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sample.exe")
            with open(path, "wb") as f:
                f.write(b"benign")
            wrong = hashlib.sha256(b"something else").hexdigest()

            snap = snapshot(processes=[proc("sample.exe", path)])
            iocs = {"sha256": {wrong}, "md5": set(), "ip": set(), "filename": set()}
            result = match_iocs(snap, iocs)

        self.assertEqual(result["summary"]["files_hashed"], 1)
        self.assertEqual(result["summary"]["total_matches"], 0)

    def test_scheduled_task_execute_is_a_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "task.exe")
            with open(path, "wb") as f:
                f.write(b"taskdata")
            digest = hashlib.sha256(b"taskdata").hexdigest()

            snap = snapshot(tasks=[{"name": "T", "path": "\\", "execute": path}])
            iocs = {"sha256": {digest}, "md5": set(), "ip": set(), "filename": set()}
            result = match_iocs(snap, iocs)

        self.assertEqual(result["summary"]["total_matches"], 1)
        self.assertEqual(result["matches"][0]["where"], "scheduled_task")

    def test_ioc_counts_reported(self):
        snap = snapshot()
        iocs = {"sha256": {"a" * 64}, "md5": set(), "ip": {"1.1.1.1"}, "filename": {"x.exe"}}
        result = match_iocs(snap, iocs)
        self.assertEqual(result["ioc_counts"], {"sha256": 1, "md5": 0, "ip": 1, "filename": 1})


def hash_iocs(digest):
    return {"sha256": {digest}, "md5": set(), "ip": set(), "filename": set()}


def task_with(execute, execute_resolved=None):
    action = {"type": "exec", "execute": execute, "arguments": None,
              "execute_resolved": execute_resolved, "class_id": None}
    return {"name": "T", "path": "\\", "execute": execute, "execute_resolved": execute_resolved,
            "actions": [action]}


class TaskPathResolutionTests(unittest.TestCase):
    """Phase 1.1: Task-execute ist kein sauberer Pfad (%windir%, Quotes)."""

    def test_env_var_execute_is_hashed_via_resolved_path(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tool.exe")
            with open(path, "wb") as f:
                f.write(b"tool")
            digest = hashlib.sha256(b"tool").hexdigest()
            with mock.patch.dict(os.environ, {"SYSINFO_IOC_DIR": d}):
                # wie vom Collector: execute roh, execute_resolved fehlt (alter Snapshot)
                snap = snapshot(tasks=[{"name": "T", "path": "\\", "execute": '"%SYSINFO_IOC_DIR%\\tool.exe"'}])
                result = match_iocs(snap, hash_iocs(digest))
        self.assertEqual(result["summary"]["total_matches"], 1)

    def test_all_exec_actions_are_candidates(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "second.exe")
            with open(path, "wb") as f:
                f.write(b"second")
            digest = hashlib.sha256(b"second").hexdigest()
            t = task_with("C:\\Windows\\first.exe", "C:\\Windows\\first.exe")
            t["actions"].append({"type": "exec", "execute": path, "arguments": None,
                                 "execute_resolved": path, "class_id": None})
            t["actions"].append({"type": "com", "execute": None, "arguments": None,
                                 "execute_resolved": None, "class_id": "{X}"})
            result = match_iocs(snapshot(tasks=[t]), hash_iocs(digest))
        self.assertEqual(result["summary"]["total_matches"], 1)

    def test_filename_match_on_quoted_execute(self):
        t = task_with('"C:\\Tools\\Evil.exe"', "C:\\Tools\\Evil.exe")
        iocs = {"sha256": set(), "md5": set(), "ip": set(), "filename": {"evil.exe"}}
        self.assertEqual(match_iocs(snapshot(tasks=[t]), iocs)["summary"]["total_matches"], 1)


class SkipTests(unittest.TestCase):
    """Phase 1.1/1.2: Übersprünge werden gezählt, Netzwerkpfade nie angefasst."""

    def _run(self, path):
        snap = snapshot(tasks=[task_with(path, path)])
        with mock.patch("ioc.os.path.isfile", return_value=False) as isfile, \
             mock.patch("ioc._hash_file") as hash_file:
            result = match_iocs(snap, hash_iocs("a" * 64))
        return result["summary"], isfile, hash_file

    def test_unc_paths_are_never_touched(self):
        for path in (r"\\host\share\x.exe", "//host/share/x.exe", r"\\?\UNC\host\share\x.exe"):
            with self.subTest(path=path):
                summary, isfile, hash_file = self._run(path)
                self.assertEqual(summary["skipped_remote"], 1)
                isfile.assert_not_called()
                hash_file.assert_not_called()

    def test_env_var_expanding_to_unc_is_not_touched(self):
        with mock.patch.dict(os.environ, {"SYSINFO_SHARE": r"\\evil\c$"}):
            snap = snapshot(tasks=[{"name": "T", "path": "\\", "execute": "%SYSINFO_SHARE%\\x.exe"}])
            with mock.patch("ioc.os.path.isfile") as isfile, mock.patch("ioc._hash_file") as hash_file:
                result = match_iocs(snap, hash_iocs("a" * 64))
        self.assertEqual(result["summary"]["skipped_remote"], 1)
        isfile.assert_not_called()
        hash_file.assert_not_called()

    def test_unresolved_env_var_is_skipped(self):
        summary, isfile, _ = self._run(r"%SYSINFO_GIBT_ES_NICHT%\x.exe")
        self.assertEqual(summary["skipped_unresolved"], 1)
        isfile.assert_not_called()

    def test_relative_path_is_skipped(self):
        summary, isfile, _ = self._run("cmd.exe")
        self.assertEqual(summary["skipped_relative"], 1)
        isfile.assert_not_called()

    def test_missing_file_is_counted(self):
        summary, isfile, _ = self._run(os.path.abspath("gibt-es-nicht-4711.exe"))
        self.assertEqual(summary["skipped_not_found"], 1)
        isfile.assert_called_once()

    def test_extended_local_path_is_local(self):
        from ioc import _path_status
        self.assertEqual(_path_status("\\\\?\\C:\\Windows\\x.exe"), "ok" if os.name == "nt" else "relative")


class ProcessNameFallbackTests(unittest.TestCase):
    """Phase 1.4: Prozesse ohne lesbaren Pfad über den Namen matchen."""

    def test_exe_none_matches_by_name(self):
        snap = snapshot(processes=[{"name": "Mimikatz.exe", "exe": None, "pid": 7}])
        iocs = {"sha256": set(), "md5": set(), "ip": set(), "filename": {"mimikatz.exe"}}
        result = match_iocs(snap, iocs)
        self.assertEqual(result["summary"]["total_matches"], 1)
        self.assertEqual(result["matches"][0]["detail"]["pid"], 7)

    def test_no_double_match_when_exe_known(self):
        snap = snapshot(processes=[proc("mimikatz.exe", r"C:\x\mimikatz.exe")])
        iocs = {"sha256": set(), "md5": set(), "ip": set(), "filename": {"mimikatz.exe"}}
        self.assertEqual(match_iocs(snap, iocs)["summary"]["total_matches"], 1)


class IpNormalisationTests(unittest.TestCase):
    """Phase 1.5: gleiche Normalisierung auf beiden Seiten."""

    def _match(self, ioc_token, remote):
        kind, value = _classify(ioc_token)
        self.assertEqual(kind, "ip")
        iocs = {"sha256": set(), "md5": set(), "ip": {value}, "filename": set()}
        return match_iocs(snapshot(connections=[conn(remote)]), iocs)["summary"]["total_matches"]

    def test_ipv4_mapped_connection_matches_ipv4_ioc(self):
        self.assertEqual(self._match("185.220.101.1", "::ffff:185.220.101.1"), 1)

    def test_ipv4_mapped_ioc_matches_ipv4_connection(self):
        self.assertEqual(self._match("::ffff:185.220.101.1", "185.220.101.1"), 1)

    def test_scope_id_is_ignored(self):
        self.assertEqual(self._match("fe80::1", "fe80::1%12"), 1)
        self.assertEqual(self._match("fe80::1%3", "fe80::1"), 1)


class UnrecognizedTests(unittest.TestCase):
    """Phase 1.3: nicht zuordenbare Zeilen werden gemeldet statt still Dateiname."""

    def test_rejected_tokens(self):
        for token in ("a" * 40, r"C:\Tools\evil.exe", "/tmp/x", "1.2.3.4:443", "[::1]:80",
                      "evil.exe,trojan", "a;b"):
            with self.subTest(token=token):
                self.assertEqual(_classify(token)[0], "unrecognized")

    def test_plain_filenames_still_accepted(self):
        for token in ("evil.exe", "My Tool.exe", "svchost"):
            with self.subTest(token=token):
                self.assertEqual(_classify(token)[0], "filename")

    def test_load_reports_line_numbers_and_reasons(self):
        content = "# Kommentar\nevil.exe\n" + "b" * 40 + "\nC:\\x\\y.exe\n1.2.3.4:80\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "iocs.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            iocs = load_iocs(path)
        self.assertEqual(iocs["filename"], {"evil.exe"})
        self.assertEqual([u["line"] for u in iocs["unrecognized"]], [3, 4, 5])
        self.assertIn("SHA1", iocs["unrecognized"][0]["reason"])
        self.assertIn("Port", iocs["unrecognized"][2]["reason"])
        # durchgereicht ins Ergebnis
        self.assertEqual(len(match_iocs(snapshot(), iocs)["unrecognized"]), 3)

    def test_example_file_loads_without_unrecognized(self):
        iocs = load_iocs(os.path.join(os.path.dirname(__file__), "..", "iocs.example.txt"))
        self.assertEqual(iocs["unrecognized"], [])


if __name__ == "__main__":
    unittest.main()
