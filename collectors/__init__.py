"""
collectors – passive Host-Datensammler.

Jedes Modul stellt eine Funktion bereit, die ein JSON-serialisierbares Dict
zurückgibt. `collect_system_info()` führt sie zu einem Gesamt-Snapshot zusammen.

Neue Datenquellen (z. B. Netzwerkverbindungen, Persistenz) als eigenes Modul
hier ablegen und in `collect_system_info()` eintragen.
"""

from typing import Any, Callable, Dict, List

from .meta import get_meta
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
    "get_meta",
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
    """
    Sammelt alle Teilinformationen in einem Dictionary.

    Jeder Collector läuft isoliert: Wirft einer, wird sein Schlüssel mit einem
    typgleichen leeren Fallback ({} bzw. []) belegt und der Fehler unter
    `collector_errors` als {collector, error, msg} vermerkt. Ein einzelner
    Fehler kostet so nie den ganzen Lauf (kein Report, kein JSON).
    """
    errors: List[Dict[str, Any]] = []

    def safe(name: str, fn: Callable[[], Any], fallback: Any) -> Any:
        try:
            return fn()
        except Exception as e:  # bewusst breit; KeyboardInterrupt bleibt durch
            errors.append({"collector": name, "error": type(e).__name__, "msg": str(e)})
            return fallback

    # Funktionen hier (zur Laufzeit) auflösen statt in einer Modul-Liste,
    # damit sie in Tests per mock.patch("collectors.<name>") ersetzbar sind.
    snapshot: Dict[str, Any] = {
        "meta": safe("meta", get_meta, {}),
        "os": safe("os", get_os_info, {}),
        "cpu": safe("cpu", get_cpu_info, {}),
        "memory": safe("memory", get_memory_info, {}),
        "disk": safe("disk", get_disk_info, {}),
        "network": safe("network", get_network_info, []),
        "network_connections": safe("network_connections", get_network_connections, {}),
        "persistence": safe("persistence", get_persistence, {}),
        "gpus": safe("gpus", get_gpu_info, []),
        "processes": safe("processes", analyze_processes, {}),
    }
    snapshot["collector_errors"] = errors
    return snapshot
