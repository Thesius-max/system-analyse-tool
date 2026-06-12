"""Informationen zum Root-/System-Filesystem."""

import platform
from typing import Any, Dict

import psutil


def get_disk_info() -> Dict[str, Any]:
    """Liefert Informationen zum Root-Filesystem."""
    path = "C:\\" if platform.system() == "Windows" else "/"

    usage = psutil.disk_usage(path)
    return {
        "mount_point": path,
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "percent_used": usage.percent,
    }
