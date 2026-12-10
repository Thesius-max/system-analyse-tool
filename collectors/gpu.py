"""
GPU-Informationen.

Strategie:
1. Unter Windows zuerst über WMI (Win32_VideoController) -> AMD/NVIDIA/Intel.
2. Fallback: pynvml (nur NVIDIA, liefert auch Load/Temperatur).

Optionale Abhängigkeit pynvml (Paket: nvidia-ml-py) degradiert still: fehlt
sie oder kein NVIDIA-Treiber vorhanden, gibt es einfach keine NVIDIA-Daten.
"""

import json
import platform
import subprocess
from typing import Any

try:
    import pynvml
except ImportError:
    pynvml = None


def _get_gpu_info_windows_via_wmi() -> list[dict[str, Any]]:
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                (
                    # UTF-8 ohne BOM erzwingen (Konsolen-Codepage != Python-Default)
                    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
                    "Get-CimInstance Win32_VideoController | "
                    "Select-Object Name,AdapterRAM,DriverVersion,PNPDeviceID | "
                    "ConvertTo-Json"
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            timeout=15,
        )
    except Exception:
        return []

    output = (completed.stdout or "").strip().lstrip("\ufeff")
    if not output:
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []

    if isinstance(data, dict):
        gpus_raw = [data]
    else:
        gpus_raw = data

    result: list[dict[str, Any]] = []

    for idx, gpu in enumerate(gpus_raw):
        name = gpu.get("Name")
        pnp = (gpu.get("PNPDeviceID") or "").upper()

        mem_bytes = gpu.get("AdapterRAM") or 0
        mem_total_mb = round(mem_bytes / (1024 ** 2)) if mem_bytes else None

        vendor = None
        name_upper = (name or "").upper()
        if "NVIDIA" in name_upper or "VEN_10DE" in pnp:
            vendor = "NVIDIA"
        elif "AMD" in name_upper or "RADEON" in name_upper or "VEN_1002" in pnp:
            vendor = "AMD"
        elif "INTEL" in name_upper or "VEN_8086" in pnp:
            vendor = "Intel"

        result.append(
            {
                "id": idx,
                "name": name,
                "vendor": vendor,
                "memory_total_mb": mem_total_mb,
                "memory_used_mb": None,
                "load_percent": None,
                "temperature_c": None,
                "driver_version": gpu.get("DriverVersion"),
            }
        )

    return result


def _get_gpu_info_via_nvml() -> list[dict[str, Any]]:
    """Liest NVIDIA-GPUs über pynvml aus (liefert auch Load/Temperatur)."""
    if pynvml is None:
        return []

    try:
        pynvml.nvmlInit()
    except Exception:
        # Kein NVIDIA-Treiber installiert o.ä.
        return []

    gpus: list[dict[str, Any]] = []
    try:
        try:
            driver = pynvml.nvmlSystemGetDriverVersion()
            if isinstance(driver, bytes):
                driver = driver.decode()
        except pynvml.NVMLError:
            driver = None

        for idx in range(pynvml.nvmlDeviceGetCount()):
            handle = pynvml.nvmlDeviceGetHandleByIndex(idx)

            name = pynvml.nvmlDeviceGetName(handle)
            if isinstance(name, bytes):
                name = name.decode()

            mem = pynvml.nvmlDeviceGetMemoryInfo(handle)

            try:
                load = pynvml.nvmlDeviceGetUtilizationRates(handle).gpu
            except pynvml.NVMLError:
                load = None

            try:
                temp = pynvml.nvmlDeviceGetTemperature(
                    handle, pynvml.NVML_TEMPERATURE_GPU
                )
            except pynvml.NVMLError:
                temp = None

            gpus.append(
                {
                    "id": idx,
                    "name": name,
                    "vendor": "NVIDIA",
                    "memory_total_mb": round(mem.total / (1024 ** 2)),
                    "memory_used_mb": round(mem.used / (1024 ** 2)),
                    "load_percent": load,
                    "temperature_c": temp,
                    "driver_version": driver,
                }
            )
    except Exception:
        pass
    finally:
        try:
            pynvml.nvmlShutdown()
        except Exception:
            pass

    return gpus


def get_gpu_info() -> list[dict[str, Any]]:
    """
    Liefert GPU-Informationen:

    1. Unter Windows zuerst über WMI (Win32_VideoController)
       -> funktioniert für AMD, NVIDIA, Intel.
       Achtung: AdapterRAM ist ein 32-Bit-Wert, bei GPUs mit >4 GB VRAM
       ist die Angabe daher falsch (bekannte WMI-Limitierung).
    2. Fallback: pynvml (nur NVIDIA, liefert auch Load/Temperatur).
    """
    # 1) Windows-Weg: WMI/CIM
    if platform.system() == "Windows":
        gpus = _get_gpu_info_windows_via_wmi()
        if gpus:
            return gpus

    # 2) Fallback: pynvml (z.B. auf Linux/NVIDIA, oder wenn WMI nichts liefert)
    return _get_gpu_info_via_nvml()
