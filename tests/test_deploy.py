"""Der USB-Build kopiert Top-Level-Module aus einer festen Liste – sie muss vollständig sein."""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BuildListTests(unittest.TestCase):
    def test_every_top_level_module_is_copied(self):
        with open(os.path.join(ROOT, "deploy", "build_usb.ps1"), encoding="utf-8-sig") as f:
            script = f.read()
        block = re.search(r"\$files\s*=\s*@\((.*?)\)", script, re.S).group(1)
        listed = set(re.findall(r'"([^"]+)"', block))
        modules = {n for n in os.listdir(ROOT) if n.endswith(".py")}
        self.assertEqual(modules - listed, set())


if __name__ == "__main__":
    unittest.main()
