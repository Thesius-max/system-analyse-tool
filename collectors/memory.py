"""Arbeitsspeicher-Informationen (in Bytes)."""

from typing import Any, Dict

import psutil


def get_memory_info() -> Dict[str, Any]:
    """Liefert Informationen zum Arbeitsspeicher (in Bytes)."""
    vmem = psutil.virtual_memory()
    return {
        "total_bytes": vmem.total,
        "available_bytes": vmem.available,
        "used_bytes": vmem.used,
        "percent_used": vmem.percent,
    }
