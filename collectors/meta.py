"""
Metadaten zum Snapshot selbst (wer/wann/womit gesammelt).

Wichtig für den Diff: Ein Snapshot ohne Adminrechte sieht weniger (exe=None,
fremde Hives/Profile) – ein Vergleich über unterschiedliche Rechtekontexte
erzeugt sonst scheinbare Änderungen. `schema` erlaubt dem Diff, Kategorien
als nicht vergleichbar zu markieren, deren Form/Identität sich zwischen
Tool-Versionen geändert hat.
"""

import ctypes
import os
import platform
from datetime import datetime
from typing import Any, Dict

TOOL_VERSION = "1.1.0"

# Schema-Historie (für diff.SCHEMA_CHANGES):
#   1 – ohne meta (alle Snapshots vor Phase 1)
#   2 – Registry je Benutzer (HKU\SID) + weitere Orte, Startup aller Profile
#       inkl. .lnk-Ziel, Tasks mit allen Aktionen, Treiber, UDP-Listener
SCHEMA_VERSION = 2


def _is_admin() -> bool | None:
    """True/False, wenn ermittelbar; None sonst."""
    try:
        if platform.system() == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return None


def get_meta() -> Dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        # mit Zeitzone, damit Snapshots verschiedener Rechner vergleichbar sind
        "created": datetime.now().astimezone().isoformat(timespec="seconds"),
        "is_admin": _is_admin(),
    }
