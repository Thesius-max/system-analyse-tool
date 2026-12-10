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

    def test_short_hex_is_not_a_hash(self):
        # 40 Hex (SHA1) wird nicht als Hash erkannt -> Dateiname
        self.assertEqual(_classify("a" * 40), ("filename", "a" * 40))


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


if __name__ == "__main__":
    unittest.main()
