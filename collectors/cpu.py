"""CPU-Informationen über py-cpuinfo und psutil."""

from typing import Any, Dict

import psutil
from cpuinfo import get_cpu_info as _get_cpu_info_raw


def get_cpu_info() -> Dict[str, Any]:
    """Nutzt py-cpuinfo und psutil, um CPU-Infos zu sammeln."""
    info = _get_cpu_info_raw()

    cpu_name = info.get("brand_raw", "Unbekannt")
    arch = info.get("arch", "Unbekannt")
    bits = info.get("bits", "Unbekannt")

    freq = psutil.cpu_freq()
    current_mhz = freq.current if freq else None
    max_mhz = freq.max if freq else None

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
