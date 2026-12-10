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
    """
    Gibt die gesammelten Systeminformationen formatiert im Terminal aus.

    Abschnitte, deren Collector fehlgeschlagen ist (`collector_errors`) oder
    die im Snapshot fehlen, werden mit Fehlerhinweis übersprungen statt die
    ganze Ausgabe abzubrechen.
    """
    failed = {e.get("collector"): e for e in info.get("collector_errors", [])}

    print("=" * 60)
    print("SYSTEM-INFORMATIONEN")
    print("=" * 60)

    if failed:
        print(
            f"\n[!] Unvollständige Daten: {len(failed)} Collector(s) fehlgeschlagen "
            f"({', '.join(sorted(failed))})"
        )

    sections = [
        ("os", "System", _print_os),
        ("cpu", "CPU", _print_cpu),
        ("memory", "RAM", _print_memory),
        ("disk", "Storage", _print_disk),
        ("network", "Netzwerk-Interfaces", _print_network),
        ("gpus", "GPU(s)", _print_gpus),
        ("network_connections", "Netzwerkverbindungen", _print_network_connections),
        ("persistence", "Persistenz / Autostart", _print_persistence),
        ("processes", "Prozesse", _print_processes),
    ]
    for key, title, printer in sections:
        if key in failed or key not in info:
            err = failed.get(key)
            reason = f"{err.get('error')}: {err.get('msg')}" if err else "nicht im Snapshot"
            print(f"\n[{title}]")
            print(f"  [!] Nicht verfügbar – Collector-Fehler ({reason})")
            continue
        printer(info[key])

    print("\n" + "=" * 60)


def _print_os(os_info: Dict[str, Any]) -> None:
    print("\n[System]")
    print(f"  Hostname      : {os_info['hostname']}")
    print(
        f"  OS            : {os_info['os']} {os_info['os_release']} "
        f"({os_info['architecture']})"
    )
    print(f"  Version       : {os_info['os_version']}")


def _print_cpu(cpu: Dict[str, Any]) -> None:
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


def _print_memory(mem: Dict[str, Any]) -> None:
    print("\n[RAM]")
    print(f"  Gesamt        : {bytes_to_gb(mem['total_bytes'])} GB")
    print(f"  Benutzt       : {bytes_to_gb(mem['used_bytes'])} GB")
    print(f"  Verfügbar     : {bytes_to_gb(mem['available_bytes'])} GB")
    print(f"  Auslastung    : {mem['percent_used']} %")


def _print_disk(disk: Dict[str, Any]) -> None:
    print("\n[Storage]")
    print(f"  Mount-Point   : {disk['mount_point']}")
    print(f"  Gesamt        : {bytes_to_gb(disk['total_bytes'])} GB")
    print(f"  Benutzt       : {bytes_to_gb(disk['used_bytes'])} GB")
    print(f"  Frei          : {bytes_to_gb(disk['free_bytes'])} GB")
    print(f"  Auslastung    : {disk['percent_used']} %")


def _print_network(net: list) -> None:
    print("\n[Netzwerk-Interfaces]")
    if not net:
        print("  Keine Interfaces gefunden.")
        return
    for iface in net:
        print(f"  Interface     : {iface['name']}")
        print(f"    MAC         : {iface['mac']}")
        print(f"    IPv4        : {iface['ipv4']}")


def _print_gpus(gpus: list) -> None:
    print("\n[GPU(s)]")
    if not gpus:
        print("  Keine GPU-Informationen verfügbar "
              "(weder WMI noch pynvml liefern Daten).")
        return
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


def _print_processes(proc_info: Dict[str, Any]) -> None:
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


def _format_endpoint(ip: Any, port: Any) -> str:
    """Stellt 'ip:port' dar; fehlende Teile werden zu '*'."""
    return f"{ip if ip is not None else '*'}:{port if port is not None else '*'}"


def _print_network_connections(conns: Dict[str, Any]) -> None:
    """Gibt die Netzwerkverbindungen aus (Fokus: lauschende Sockets je Prozess)."""
    summary = conns["summary"]

    print("\n[Netzwerkverbindungen]")
    print(f"  Gesamt        : {summary['total']}")
    print(f"  Lauschend     : {summary['listening_count']}")
    print(f"  Aktiv (estab.): {summary['established_count']}")
    print(
        f"  Ohne Prozess  : {summary['without_process']} "
        "(PID nicht auflösbar, evtl. erhöhte Rechte nötig)"
    )

    for err in conns["errors"]:
        print(f"  ! {err['error']}: {err['msg']}")

    listening = conns["listening"]
    if listening:
        print("\n  Lauschende Sockets (Top 15):")
        for c in listening[:15]:
            proc = c["process"] or "<unbekannt>"
            pid = c["pid"] if c["pid"] is not None else "—"
            local = _format_endpoint(c["local_address"], c["local_port"])
            print(f"    {c['proto']:<5} {local:<24} PID {str(pid):>6}  {proc}")


def _print_persistence(p: Dict[str, Any]) -> None:
    """Gibt die Autostart-Persistenz aus (Fokus: nicht-MS-Aufgaben + Verdacht)."""
    print("\n[Persistenz / Autostart]")

    if not p["supported"]:
        print("  Nicht unterstützt (nur unter Windows verfügbar).")
        return

    summary = p["summary"]
    print(f"  Registry-Run  : {summary['registry_run_count']}")
    print(f"  Autostart-Ord.: {summary['startup_items_count']}")
    print(f"  Geplante Tasks: {summary['scheduled_tasks_count']}")
    print(f"  Auto-Dienste  : {summary['autostart_services_count']}")
    print(f"  Verdächtig    : {summary['suspicious_count']} (Pfad in temp/tmp/downloads)")

    # Registry-Run-Einträge sind wenige und sehr aussagekräftig -> alle zeigen
    if p["registry_run"]:
        print("\n  Registry-Run-Einträge:")
        for e in p["registry_run"]:
            flag = "  [!]" if e["suspicious"] else ""
            print(f"    {e['hive']}\\...\\{e['name']}{flag}")
            print(f"        -> {e['command']}")

    if p["startup_folders"]:
        print("\n  Autostart-Ordner:")
        for e in p["startup_folders"]:
            flag = "  [!]" if e["suspicious"] else ""
            print(f"    ({e['scope']}) {e['entry']}{flag}")

    # Geplante Aufgaben: nur die nicht von Microsoft mitgelieferten zeigen
    custom_tasks = [t for t in p["scheduled_tasks"] if not t["is_microsoft"]]
    if custom_tasks:
        print(f"\n  Geplante Aufgaben (nicht-Microsoft, {len(custom_tasks)}):")
        for t in custom_tasks[:15]:
            flag = "  [!]" if t["suspicious"] else ""
            exe = t["execute"] or "<keine Aktion>"
            print(f"    {t['path']}{t['name']}{flag}")
            print(f"        -> {exe}")

    suspicious_services = [s for s in p["services"] if s["suspicious"]]
    if suspicious_services:
        print(f"\n  Verdächtige Auto-Dienste ({len(suspicious_services)}):")
        for s in suspicious_services:
            print(f"    {s['name']} -> {s['binpath']}")

    for err in p["errors"]:
        print(f"  ! {err['source']}: {err['error']}")


def _fmt_diff_listening(c: Dict[str, Any]) -> str:
    return (
        f"{c.get('proto')} {c.get('local_address')}:{c.get('local_port')} "
        f"({c.get('process') or '?'} PID {c.get('pid')})"
    )


def _fmt_diff_registry(e: Dict[str, Any]) -> str:
    return f"{e.get('hive')}\\...\\{e.get('name')} -> {e.get('command')}"


def _fmt_diff_startup(e: Dict[str, Any]) -> str:
    return f"({e.get('scope')}) {e.get('entry')}"


def _fmt_diff_task(t: Dict[str, Any]) -> str:
    return f"{t.get('path')}{t.get('name')} -> {t.get('execute')}"


def _fmt_diff_service(s: Dict[str, Any]) -> str:
    return f"{s.get('name')} -> {s.get('binpath')}"


def _fmt_diff_process(p: Dict[str, Any]) -> str:
    return f"{p.get('name')} ({p.get('exe')})"


_DIFF_FORMATTERS = {
    "listening": _fmt_diff_listening,
    "registry_run": _fmt_diff_registry,
    "startup_folders": _fmt_diff_startup,
    "scheduled_tasks": _fmt_diff_task,
    "services": _fmt_diff_service,
    "processes": _fmt_diff_process,
}


def print_diff(result: Dict[str, Any]) -> None:
    """Gibt das Ergebnis-Dict von compute_diff() formatiert aus."""
    print("=" * 60)
    print("SNAPSHOT-DIFF (Veränderungen gegenüber der Baseline)")
    print("=" * 60)

    if not result.get("valid"):
        print(f"\n[!] {result.get('error')}")
        return

    if result["baseline_host"] != result["current_host"]:
        print(
            f"\n[!] Achtung: Baseline-Host '{result['baseline_host']}' weicht vom "
            f"aktuellen Host '{result['current_host']}' ab – Vergleich evtl. nicht sinnvoll."
        )

    if result["unavailable_categories"]:
        print(
            "\n[i] Nicht vergleichbar (fehlt in Baseline oder Collector-Fehler, übersprungen): "
            + ", ".join(result["unavailable_categories"])
        )

    summary = result["summary"]
    print(f"\nNeu: {summary['total_added']}   Verschwunden: {summary['total_removed']}\n")

    for cid, cat in result["categories"].items():
        added = cat["added"]
        removed = cat["removed"]
        if not added and not removed:
            continue

        fmt = _DIFF_FORMATTERS.get(cid, lambda x: str(x))
        print(f"[{cat['label']}]  +{len(added)} / -{len(removed)}")
        for it in added:
            print(f"  + {fmt(it)}")
        for it in removed:
            print(f"  - {fmt(it)}")
        print()

    if summary["total_added"] == 0 and summary["total_removed"] == 0:
        print("Keine Veränderungen gegenüber der Baseline.")


def _fmt_ioc_match(m: Dict[str, Any]) -> str:
    d = m["detail"]
    if m["type"] == "ip":
        return (
            f"[ip] {m['ioc']}  Verbindung: {d.get('process') or '?'} "
            f"PID {d.get('pid')} -> {d.get('remote')} ({d.get('proto')})"
        )
    target = d.get("exe") or d.get("execute")
    return f"[{m['type']}] {m['ioc']}  {m['where']}: {d.get('name')} ({target})"


def print_ioc_matches(result: Dict[str, Any]) -> None:
    """Gibt das Ergebnis-Dict von match_iocs() formatiert aus."""
    counts = result["ioc_counts"]
    summary = result["summary"]

    print("\n[IOC-Abgleich]")
    print(
        f"  IOCs geladen   : sha256={counts['sha256']} md5={counts['md5']} "
        f"ip={counts['ip']} filename={counts['filename']}"
    )
    print(f"  Dateien gehasht: {summary['files_hashed']}   Hash-Fehler: {summary['hash_errors']}")
    print(f"  Treffer        : {summary['total_matches']}")

    if result["matches"]:
        print()
        for m in result["matches"]:
            print(f"  [!] {_fmt_ioc_match(m)}")
    else:
        print("  Keine IOC-Treffer.")

    for e in result["errors"][:10]:
        print(f"  ! {e.get('path')}: {e.get('error')}")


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
