"""
Tests für collectors.disk.

Regression Phase 0.3: Unter Windows wird das Systemlaufwerk aus
%SystemDrive% gelesen statt hart C:\\ (WinPE, Windows auf D:).
"""

import os
import unittest
from collections import namedtuple
from unittest import mock

from collectors.disk import get_disk_info

_Usage = namedtuple("_Usage", "total used free percent")


class DiskTests(unittest.TestCase):
    def _run(self, system, env):
        with mock.patch("collectors.disk.platform.system", return_value=system), \
             mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("collectors.disk.psutil.disk_usage", return_value=_Usage(100, 40, 60, 40.0)) as du:
            info = get_disk_info()
        return info, du.call_args.args[0]

    def test_system_drive_d(self):
        info, path = self._run("Windows", {"SystemDrive": "D:"})
        self.assertEqual(path, "D:\\")
        self.assertEqual(info["mount_point"], "D:\\")

    def test_system_drive_missing_falls_back_to_c(self):
        _, path = self._run("Windows", {})
        self.assertEqual(path, "C:\\")

    def test_posix_root(self):
        _, path = self._run("Linux", {"SystemDrive": "D:"})
        self.assertEqual(path, "/")


if __name__ == "__main__":
    unittest.main()
