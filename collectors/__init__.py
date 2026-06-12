"""
collectors – passive Host-Datensammler.

Jedes Modul stellt eine Funktion bereit, die ein JSON-serialisierbares Dict
zurückgibt. `collect_system_info()` führt sie zu einem Gesamt-Snapshot zusammen.

Neue Datenquellen (z. B. Netzwerkverbindungen, Persistenz) als eigenes Modul
hier ablegen und in `collect_system_info()` eintragen.
"""

from typing import Any, Dict

from .os_info import get_os_info
from .cpu import get_cpu_info
from .memory import get_memory_info
from .disk import get_disk_info
from .network import get_network_info
from .network_connections import get_network_connections
from .persistence import get_persistence
from .gpu import get_gpu_info
from .processes import analyze_processes

__all__ = [
    "get_os_info",
    "get_cpu_info",
    "get_memory_info",
    "get_disk_info",
    "get_network_info",
    "get_network_connections",
    "get_persistence",
    "get_gpu_info",
    "analyze_processes",
    "collect_system_info",
]


def collect_system_info() -> Dict[str, Any]:
    """Sammelt alle Teilinformationen in einem Dictionary."""
    return {
        "os": get_os_info(),
        "cpu": get_cpu_info(),
        "memory": get_memory_info(),
        "disk": get_disk_info(),
        "network": get_network_info(),
        "network_connections": get_network_connections(),
        "persistence": get_persistence(),
        "gpus": get_gpu_info(),
        "processes": analyze_processes(),
    }
