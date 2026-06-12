"""Basisinformationen zu Betriebssystem und Maschine."""

import platform
import socket
from typing import Any, Dict


def get_os_info() -> Dict[str, Any]:
    """Liefert Basisinformationen zum Betriebssystem und zur Maschine."""
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "hostname": socket.gethostname(),
    }
