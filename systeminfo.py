# systeminfo.py
#
# Einfaches System-Analyse-Tool:
# - Liest CPU, RAM, Disk, Netzwerk (IP/MAC) und optional GPU aus
# - Gibt Infos im Terminal aus
# - Kann JSON exportieren (für weitere Tools)
#
# Benötigte Drittanbieter-Module:
#   pip install psutil py-cpuinfo nvidia-ml-py
#
# Nutzung im Terminal:
# python systeminfo.py / Nur Systemanalyse
# python systeminfo.py --scan-ports [IP-Adresse] / Scannt Default-Ports 1-1024
# python systeminfo.py --scan-ports [IP-Adresse] --ports [Ports eingeben] / Scannt Custom-Portliste

import json
import platform
import socket
import subprocess
from typing import Dict, Any, List

import psutil  # Systemstatistiken
from cpuinfo import get_cpu_info  # Detaillierte CPU-Infos

from process_analysis import analyze_processes
from port_scan import scan_ports # Überprüft TCP-Ports

# GPU ist optional – wenn pynvml (Paket: nvidia-ml-py) nicht installiert ist,
# werden einfach keine GPU-Daten geliefert
try:
    import pynvml
except ImportError:
    pynvml = None


def get_os_info() -> Dict[str, Any]:
    """Liefert Basisinformationen zum Betriebssystem und zur Maschine."""
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "hostname": socket.gethostname(),
    }

def get_cpu_info_dict() -> Dict[str, Any]:
    """Nutzt py-cpuinfo und psutil, um CPU-Infos zu sammeln."""
    info = get_cpu_info()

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

def get_memory_info() -> Dict[str, Any]:
    """Liefert Informationen zum Arbeitsspeicher (in Bytes)."""
    vmem = psutil.virtual_memory()
    return {
        "total_bytes": vmem.total,
        "available_bytes": vmem.available,
        "used_bytes": vmem.used,
        "percent_used": vmem.percent,
    }

def get_disk_info() -> Dict[str, Any]:
    """Liefert Informationen zum Root-Filesystem."""
    if platform.system() == "Windows":
        path = "C:\\"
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

def get_network_info() -> List[Dict[str, Any]]:
    """
    Liefert eine Liste von Netzwerk-Interfaces mit:
    - Name
    - MAC-Adresse
    - IPv4-Adresse
    """
    interfaces: List[Dict[str, Any]] = []
    addrs = psutil.net_if_addrs()

    link_families: list[int] = []

    af_link = getattr(psutil, "AF_LINK", None)
    if af_link is not None:
        link_families.append(af_link)

    af_packet = getattr(socket, "AF_PACKET", None)
    if af_packet is not None:
        link_families.append(af_packet)

    for if_name, addr_list in addrs.items():
        mac = None
        ipv4 = None

        for addr in addr_list:

            if addr.family in link_families:
                mac = addr.address

            if addr.family == socket.AF_INET:
                ipv4 = addr.address

        interfaces.append(
            {
                "name": if_name,
                "mac": mac,
                "ipv4": ipv4,
            }
        )

    return interfaces

def _get_gpu_info_windows_via_wmi() -> list[dict[str, Any]]:
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                (
                    "Get-CimInstance Win32_VideoController | "
                    "Select-Object Name,AdapterRAM,DriverVersion,PNPDeviceID | "
                    "ConvertTo-Json"
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    except Exception:
        return []

    output = completed.stdout.strip()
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

def bytes_to_gb(value: int) -> float:
    """Hilfsfunktion: Bytes -> Gigabytes (2 Nachkommastellen)."""
    return round(value / (1024 ** 3), 2)

def print_human_readable(info: Dict[str, Any]) -> None:
    """Gibt die gesammelten Systeminformationen formatiert im Terminal aus."""
    os_info = info["os"]
    cpu = info["cpu"]
    mem = info["memory"]
    disk = info["disk"]
    net = info["network"]
    gpus = info["gpus"]

    print("=" * 60)
    print("SYSTEM-INFORMATIONEN")
    print("=" * 60)

    # OS
    print("\n[System]")
    print(f"  Hostname      : {os_info['hostname']}")
    print(
        f"  OS            : {os_info['os']} {os_info['os_release']} "
        f"({os_info['architecture']})"
    )
    print(f"  Version       : {os_info['os_version']}")

    # CPU
    print("\n[CPU]")
    print(f"  Name          : {cpu['name']}")
    print(f"  Architektur   : {cpu['architecture']} ({cpu['bits']} Bit)")
    print(
        f"  Kerne         : {cpu['physical_cores']} physisch / "
        f"{cpu['logical_cores']} logisch"
    )
    if cpu["current_freq_mhz"] is not None:
        takt = f"  Takt          : {cpu['current_freq_mhz']:.0f} MHz"
        # max_freq kann je nach System None oder 0 sein -> nur ausgeben, wenn brauchbar
        if cpu["max_freq_mhz"]:
            takt += f" (max {cpu['max_freq_mhz']:.0f} MHz)"
        print(takt)
    print("  Auslastung je logischem Kern (%):")
    for idx, usage in enumerate(cpu["per_cpu_usage_percent"]):
        print(f"    Core {idx:02d}: {usage:5.1f}%")

    # RAM
    print("\n[RAM]")
    print(f"  Gesamt        : {bytes_to_gb(mem['total_bytes'])} GB")
    print(f"  Benutzt       : {bytes_to_gb(mem['used_bytes'])} GB")
    print(f"  Verfügbar     : {bytes_to_gb(mem['available_bytes'])} GB")
    print(f"  Auslastung    : {mem['percent_used']} %")

    # Disk
    print("\n[Storage]")
    print(f"  Mount-Point   : {disk['mount_point']}")
    print(f"  Gesamt        : {bytes_to_gb(disk['total_bytes'])} GB")
    print(f"  Benutzt       : {bytes_to_gb(disk['used_bytes'])} GB")
    print(f"  Frei          : {bytes_to_gb(disk['free_bytes'])} GB")
    print(f"  Auslastung    : {disk['percent_used']} %")

    # Network
    print("\n[Netzwerk-Interfaces]")
    if not net:
        print("  Keine Interfaces gefunden.")
    else:
        for iface in net:
            print(f"  Interface     : {iface['name']}")
            print(f"    MAC         : {iface['mac']}")
            print(f"    IPv4        : {iface['ipv4']}")

    # GPU
    print("\n[GPU(s)]")
    if not gpus:
        print("  Keine GPU-Informationen verfügbar "
              "(weder WMI noch GPUtil liefern Daten).")
    else:
        for gpu in gpus:
            print(f"  ID            : {gpu.get('id')}")
            print(f"    Name        : {gpu.get('name')}")
            vendor = gpu.get("vendor")
            if vendor:
                print(f"    Hersteller  : {vendor}")
            driver = gpu.get("driver_version")
            if driver:
                print(f"    Treiber     : {driver}")

            total_mb = gpu.get("memory_total_mb")
            used_mb = gpu.get("memory_used_mb")
            if total_mb is not None:
                if used_mb is not None:
                    print(f"    VRAM        : {used_mb} / {total_mb} MB")
                else:
                    print(f"    VRAM        : {total_mb} MB")

            load = gpu.get("load_percent")
            if load is not None:
                print(f"    Load        : {load:.1f} %")

            temp = gpu.get("temperature_c")
            if temp is not None:
                print(f"    Temperatur  : {temp} °C")

    proc_info = info["processes"]
    summary = proc_info["summary"]

    print("\n[Prozesse]")
    print(f"  Gesamtanzahl  : {summary['total_processes']}")
    print(f"  Verdächtig    : {summary['suspicious_count']}")
    print(f"  Unbekannt     : {summary['unknown_count']} (Pfad nicht lesbar, z.B. AccessDenied)")
    print(f"  Fehler beim Auslesen: {summary['errors']}")

    if summary["suspicious_count"] > 0:
        print("\n  Verdächtige Prozesse (Top 10):")
        for p in proc_info["suspicious"][:10]:
            name = p["name"] or "<kein Name>"
            exe = p["exe"] or "<kein Pfad>"
            print(f"    PID {p['pid']:>5} | {name:<25} | {exe}")

    print("\n" + "=" * 60)

def collect_system_info() -> Dict[str, Any]:
    """Sammelt alle Teilinformationen in einem Dictionary."""
    return {
        "os": get_os_info(),
        "cpu": get_cpu_info_dict(),
        "memory": get_memory_info(),
        "disk": get_disk_info(),
        "network": get_network_info(),
        "gpus": get_gpu_info(),
        "processes": analyze_processes(),
    }

def main() -> None:
    """CLI-Einstiegspunkt: Ausgabe + optionaler JSON-Export."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Einfaches System-Analyse-Tool (CPU, RAM, Disk, Netzwerk, GPU)."
    )

    parser.add_argument(
        "--json",
        metavar="DATEI",
        help="Speichere die Daten als JSON-Datei.",
    )

    parser.add_argument(
        "--scan-ports",
        metavar="HOST",
        help="Führe einen TCP-Portscan gegen Host durch",
    )

    parser.add_argument(
        "--ports",
        default="1-1024",
        help="Zu scannende Ports, z.B. '1-1024' oder '22,80,443' oder Kombinationen",
    )

    args = parser.parse_args()

    # Portscan-Modus: nur scannen, keine Systeminfos
    if args.scan_ports:
        host = args.scan_ports
        print(f"[+] Starte Portscan für Host: {host} (Ports: {args.ports})\n")

        scan_result = scan_ports(host, port_spec=args.ports)

        print("=" * 60)
        print(f"PORTSCAN-ERGEBNIS FÜR {scan_result['host']}")
        if scan_result["resolved_ip"]:
            print(f"(aufgelöste IP: {scan_result['resolved_ip']})")
        print("=" * 60)
        print(f"Gescannt wurden {len(scan_result['ports_requested'])} Ports.")
        print(f"Offene Ports: {len(scan_result['open_ports'])}\n")

        if scan_result["open_ports"]:
            print("Offene Ports:")
            for entry in scan_result["open_ports"]:
                svc = entry["service"] or "unbekannt"
                print(f"  {entry['port']:>5}  ({svc})")
        else:
            print("Keine offenen Ports gefunden.")

        if scan_result["errors"]:
            print("\nHinweise/Fehler bei einigen Ports:")
            for e in scan_result["errors"][:10]:
                print(f"  Port {e['port']}: {e['error']}")

        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(scan_result, f, indent=2)
            print(f"\n[+] Portscan-JSON gespeichert in: {args.json}")

        return  # Programmende im Portscan-Modus

    info = collect_system_info()
    print_human_readable(info)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(info, f, indent=2)
        print(f"\n[+] JSON-Daten gespeichert in: {args.json}")

if __name__ == "__main__":
    main()
