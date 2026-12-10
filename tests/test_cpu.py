"""
Tests für collectors.cpu.

Regression Phase 0.4: `psutil.cpu_freq` wirft auf Linux-VMs
(NotImplementedError) bzw. fehlt auf macOS ARM; py-cpuinfo ist optional.
Beides darf den Collector nicht abbrechen. `cpu_percent` wird gemockt, damit
die Tests nicht je 0,5 s warten.
"""

import unittest
from unittest import mock

from collectors import cpu

EXPECTED_KEYS = {
    "name", "architecture", "bits", "physical_cores", "logical_cores",
    "current_freq_mhz", "max_freq_mhz", "per_cpu_usage_percent",
}


class CpuTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("collectors.cpu.psutil.cpu_percent", return_value=[1.0, 2.0])
        patcher.start()
        self.addCleanup(patcher.stop)
        raw = mock.patch("collectors.cpu._get_cpu_info_raw", return_value={"brand_raw": "TestCPU", "arch": "X86_64", "bits": 64})
        raw.start()
        self.addCleanup(raw.stop)

    def test_cpu_freq_raises(self):
        with mock.patch("collectors.cpu.psutil.cpu_freq", side_effect=NotImplementedError):
            info = cpu.get_cpu_info()
        self.assertEqual(set(info), EXPECTED_KEYS)
        self.assertIsNone(info["current_freq_mhz"])
        self.assertIsNone(info["max_freq_mhz"])

    def test_cpu_freq_missing(self):
        with mock.patch.object(cpu, "psutil", wraps=cpu.psutil) as ps:
            del ps.cpu_freq
            ps.cpu_percent.return_value = [1.0]
            info = cpu.get_cpu_info()
        self.assertIsNone(info["current_freq_mhz"])

    def test_cpuinfo_not_installed(self):
        with mock.patch("collectors.cpu._get_cpu_info_raw", None):
            info = cpu.get_cpu_info()
        self.assertEqual(info["name"], "Unbekannt")
        self.assertEqual(set(info), EXPECTED_KEYS)

    def test_cpuinfo_raises(self):
        with mock.patch("collectors.cpu._get_cpu_info_raw", side_effect=RuntimeError("boom")):
            info = cpu.get_cpu_info()
        self.assertEqual(info["name"], "Unbekannt")

    def test_normal_case(self):
        info = cpu.get_cpu_info()
        self.assertEqual(info["name"], "TestCPU")
        self.assertEqual(info["per_cpu_usage_percent"], [1.0, 2.0])


if __name__ == "__main__":
    unittest.main()
