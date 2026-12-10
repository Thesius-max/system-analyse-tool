"""
Tests für collectors.gpu (WMI-Pfad).

Regression Phase 0.1: Der PowerShell-Aufruf muss UTF-8 dekodieren, ein
Timeout haben und darf bei stdout=None nicht crashen.
"""

import subprocess
import unittest
from unittest import mock

from collectors.gpu import _get_gpu_info_windows_via_wmi


def _completed(stdout):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


class WmiTests(unittest.TestCase):
    def test_stdout_none_returns_empty_list(self):
        with mock.patch("collectors.gpu.subprocess.run", return_value=_completed(None)):
            self.assertEqual(_get_gpu_info_windows_via_wmi(), [])

    def test_call_uses_utf8_and_timeout(self):
        with mock.patch("collectors.gpu.subprocess.run", return_value=_completed("")) as run:
            _get_gpu_info_windows_via_wmi()
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertEqual(kwargs["timeout"], 15)

    def test_timeout_degrades_silently(self):
        err = subprocess.TimeoutExpired(cmd="powershell", timeout=15)
        with mock.patch("collectors.gpu.subprocess.run", side_effect=err):
            self.assertEqual(_get_gpu_info_windows_via_wmi(), [])

    def test_single_gpu_with_bom(self):
        out = '﻿{"Name":"NVIDIA GeForce","AdapterRAM":1073741824,"DriverVersion":"1.0","PNPDeviceID":""}'
        with mock.patch("collectors.gpu.subprocess.run", return_value=_completed(out)):
            gpus = _get_gpu_info_windows_via_wmi()
        self.assertEqual(len(gpus), 1)
        self.assertEqual(gpus[0]["vendor"], "NVIDIA")
        self.assertEqual(gpus[0]["memory_total_mb"], 1024)


if __name__ == "__main__":
    unittest.main()
