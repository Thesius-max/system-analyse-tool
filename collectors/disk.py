"""Informationen zum Root-/System-Filesystem."""

import os
import platform
from typing import Any, Dict

import psutil


def get_disk_info() -> Dict[str, Any]:
    """Liefert Informationen zum Root-Filesystem."""
    if platform.system() == "Windows":
        # Systemlaufwerk statt hart C:\ (WinPE, Windows auf D: o. Ä.)
        path = os.environ.get("SystemDrive", "C:") + "\\"
    else:
        path = "/"

    usage = psutil.disk_usage(path)
    return {
        "mount_point": path,
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "percent_used": usage.percent,
    }
