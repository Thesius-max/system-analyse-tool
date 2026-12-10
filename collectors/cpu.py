"""CPU-Informationen über py-cpuinfo und psutil.

Beide Quellen degradieren still: py-cpuinfo ist optional (fehlt es oder wirft
es, bleiben Name/Architektur/Bits "Unbekannt"), und `psutil.cpu_freq` fehlt
bzw. wirft auf manchen Plattformen (macOS ARM, Linux-VMs).
"""

from typing import Any, Dict

import psutil

try:
    from cpuinfo import get_cpu_info as _get_cpu_info_raw
except ImportError:
    _get_cpu_info_raw = None


def _cpuinfo_raw() -> Dict[str, Any]:
    """py-cpuinfo-Daten oder {} (startet intern einen Subprozess, kann werfen)."""
    if _get_cpu_info_raw is None:
        return {}
    try:
        return _get_cpu_info_raw() or {}
    except Exception:
        return {}


def _cpu_freq() -> tuple[float | None, float | None]:
    """(current_mhz, max_mhz) oder (None, None), wenn nicht ermittelbar."""
    cpu_freq = getattr(psutil, "cpu_freq", None)
    if cpu_freq is None:
        return None, None
    try:
        freq = cpu_freq()
    except Exception:
        return None, None
    if not freq:
        return None, None
    return freq.current, freq.max


def get_cpu_info() -> Dict[str, Any]:
    """Nutzt py-cpuinfo und psutil, um CPU-Infos zu sammeln."""
    info = _cpuinfo_raw()

    cpu_name = info.get("brand_raw", "Unbekannt")
    arch = info.get("arch", "Unbekannt")
    bits = info.get("bits", "Unbekannt")

    current_mhz, max_mhz = _cpu_freq()

    return {
        "name": cpu_name,
        "architecture": arch,
        "bits": bits,
        "physical_cores": psutil.cpu_count(logical=False),
        "logical_cores": psutil.cpu_count(logical=True),
        "current_freq_mhz": current_mhz,
        "max_freq_mhz": max_mhz,
        # Liste der Auslastung pro logischem Core in Prozent
        "per_cpu_usage_percent": psutil.cpu_percent(percpu=True, interval=0.5),
    }
