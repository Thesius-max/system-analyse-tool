"""
report – Ausgabe-Layer.

Einzige Stelle für formatierte Terminal-Ausgabe. Die Collector-Module und
port_scan liefern nur Daten-Dicts; hier werden sie menschenlesbar gerendert.
"""

from typing import Any, Dict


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
              "(weder WMI noch pynvml liefern Daten).")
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

    # Prozesse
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


def print_port_scan(scan_result: Dict[str, Any]) -> None:
    """Gibt das Ergebnis-Dict von scan_ports() formatiert aus."""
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
