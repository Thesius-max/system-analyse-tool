"""
report – Ausgabe-Layer.

Einzige Stelle für formatierte Terminal-Ausgabe. Die Collector-Module und
port_scan liefern nur Daten-Dicts; hier werden sie menschenlesbar gerendert.
"""

from typing import Any, Dict, List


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
        print(f"\n[!] Unvollständige Daten – Collector-Fehler in {len(failed)} Quelle(n):")
        for name in sorted(failed):
            print(f"    {name}: {failed[name].get('error')}: {failed[name].get('msg')}")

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


def _flag(item: Dict[str, Any]) -> str:
    """Markierung: [!] = verdächtig (high), [?] = auffällig (low)."""
    level = item.get("suspicion_level")
    if level == "high" or (level is None and item.get("suspicious")):
        return "  [!]"
    if level == "low":
        return "  [?]"
    return ""


def _reason(item: Dict[str, Any]) -> str:
    reason = item.get("suspicious_reason")
    return f" ({reason})" if reason else ""


def _print_processes(proc_info: Dict[str, Any]) -> None:
    summary = proc_info["summary"]

    print("\n[Prozesse]")
    print(f"  Gesamtanzahl  : {summary['total_processes']}")
    print(f"  Verdächtig    : {summary['suspicious_count']}")
    if summary.get("low_suspicion_count"):
        print(f"  Auffällig     : {summary['low_suspicion_count']} (niedrige Stufe, z. B. ProgramData/AppData)")
    print(f"  Unbekannt     : {summary['unknown_count']} (Pfad nicht lesbar, z.B. AccessDenied)")

    if summary["suspicious_count"] > 0:
        print("\n  Verdächtige Prozesse (Top 10):")
        for p in proc_info["suspicious"][:10]:
            name = p["name"] or "<kein Name>"
            exe = p["exe"] or "<kein Pfad>"
            print(f"    PID {p['pid']:>5} | {name:<25} | {exe}{_reason(p)}")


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


def _fmt_task_actions(t: Dict[str, Any]) -> List[str]:
    """Aktionen eines Tasks als Anzeigezeilen (Exec: Programm + Argumente, COM: CLSID)."""
    actions = t.get("actions")
    if not isinstance(actions, list):
        return [t.get("execute") or "<keine Aktion>"]
    lines = []
    for a in actions:
        if a.get("type") == "exec":
            args = f" {a['arguments']}" if a.get("arguments") else ""
            lines.append(f"{a.get('execute')}{args}")
        elif a.get("type") == "com":
            lines.append(f"COM-Handler {a.get('class_id')}")
        else:
            lines.append("<unbekannte Aktion>")
    return lines or ["<keine Aktion>"]


def _print_persistence(p: Dict[str, Any]) -> None:
    """Gibt die Autostart-Persistenz aus (Fokus: nicht-MS-Aufgaben + Verdacht)."""
    print("\n[Persistenz / Autostart]")

    if not p["supported"]:
        print("  Nicht unterstützt (nur unter Windows verfügbar).")
        return

    summary = p["summary"]
    print(f"  Registry      : {summary['registry_run_count']}")
    print(f"  Autostart-Ord.: {summary['startup_items_count']}")
    print(f"  Geplante Tasks: {summary['scheduled_tasks_count']}")
    print(f"  Auto-Dienste  : {summary['autostart_services_count']}")
    print(f"  Treiber       : {summary.get('drivers_count', 0)}")
    print(f"  Verdächtig    : {summary['suspicious_count']} [!] (z. B. Pfad in Temp/Downloads)")
    if summary.get("low_suspicion_count"):
        print(f"  Auffällig     : {summary['low_suspicion_count']} [?] (niedrige Stufe, nur Hinweis)")

    # Registry-Einträge sind wenige und sehr aussagekräftig -> alle zeigen
    if p["registry_run"]:
        print("\n  Registry-Autostart:")
        for e in p["registry_run"]:
            who = f" [{e['user']}]" if e.get("user") else ""
            print(f"    {e['hive']}{who} {e.get('kind', 'run')}: {e['name']}{_flag(e)}{_reason(e)}")
            print(f"        -> {e['command']}")

    if p["startup_folders"]:
        print("\n  Autostart-Ordner:")
        for e in p["startup_folders"]:
            who = e.get("user") or e["scope"]
            print(f"    ({who}) {e['entry']}{_flag(e)}{_reason(e)}")
            if e.get("target"):
                args = f" {e['arguments']}" if e.get("arguments") else ""
                print(f"        -> {e['target']}{args}")

    # Geplante Aufgaben: nicht von Microsoft mitgelieferte – Microsoft-Pfad
    # nur, wenn verdächtig (Angreifer tarnen Tasks gern unter \Microsoft\)
    shown_tasks = [t for t in p["scheduled_tasks"] if not t["is_microsoft"] or t.get("suspicious")]
    if shown_tasks:
        print(f"\n  Geplante Aufgaben (nicht-Microsoft oder verdächtig, {len(shown_tasks)}):")
        for t in shown_tasks[:15]:
            print(f"    {t['path']}{t['name']}{_flag(t)}{_reason(t)}")
            for line in _fmt_task_actions(t):
                print(f"        -> {line}")
        if len(shown_tasks) > 15:
            print(f"    … und {len(shown_tasks) - 15} weitere (siehe JSON)")

    suspicious_services = [s for s in p["services"] if s["suspicious"]]
    if suspicious_services:
        print(f"\n  Verdächtige Auto-Dienste ({len(suspicious_services)}):")
        for s in suspicious_services:
            print(f"    {s['name']} -> {s['binpath']}{_reason(s)}")

    suspicious_drivers = [d for d in p.get("drivers", []) if d.get("suspicious")]
    if suspicious_drivers:
        print(f"\n  Verdächtige Treiber ({len(suspicious_drivers)}):")
        for d in suspicious_drivers:
            print(f"    {d['name']} ({d.get('start')}) -> {d.get('image_path')}{_reason(d)}")

    _print_collector_issues(p["errors"])


def _print_collector_issues(errors: List[Dict[str, Any]]) -> None:
    """Fehler eines Collectors: total = Liste fehlt, sonst nur einzelne Quellen."""
    total = [e for e in errors if e.get("total")]
    partial = [e for e in errors if not e.get("total")]
    for e in total:
        print(f"  ! Fehlgeschlagen – {e.get('source')}: {e.get('error')} {e.get('msg') or ''}".rstrip())
    if partial:
        print(f"  ! Unvollständig – {len(partial)} Quelle(n) nicht lesbar (ohne Admin üblich):")
        for e in partial[:5]:
            print(f"      {e.get('source')}: {e.get('error')}")
        if len(partial) > 5:
            print(f"      … und {len(partial) - 5} weitere (siehe JSON)")


def _fmt_diff_listening(c: Dict[str, Any]) -> str:
    return (
        f"{c.get('proto')} {c.get('local_address')}:{c.get('local_port')} "
        f"({c.get('process') or '?'} PID {c.get('pid')})"
    )


def _fmt_diff_registry(e: Dict[str, Any]) -> str:
    who = f" [{e['user']}]" if e.get("user") else ""
    return f"{e.get('hive')}{who}\\...\\{e.get('name')} -> {e.get('command')}"


def _fmt_diff_startup(e: Dict[str, Any]) -> str:
    target = f" -> {e['target']}" if e.get("target") else ""
    return f"({e.get('user') or e.get('scope')}) {e.get('entry')}{target}"


def _fmt_diff_task(t: Dict[str, Any]) -> str:
    return f"{t.get('path')}{t.get('name')} [{t.get('state')}] -> {' ; '.join(_fmt_task_actions(t))}"


def _fmt_diff_service(s: Dict[str, Any]) -> str:
    return f"{s.get('name')} -> {s.get('binpath')} ({s.get('username')})"


def _fmt_diff_driver(d: Dict[str, Any]) -> str:
    return f"{d.get('name')} ({d.get('start')}) -> {d.get('image_path')}"


def _fmt_diff_process(p: Dict[str, Any]) -> str:
    return f"{p.get('name')} ({p.get('exe')})"


_DIFF_FORMATTERS = {
    "listening": _fmt_diff_listening,
    "registry_run": _fmt_diff_registry,
    "startup_folders": _fmt_diff_startup,
    "scheduled_tasks": _fmt_diff_task,
    "services": _fmt_diff_service,
    "drivers": _fmt_diff_driver,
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

    for w in result.get("warnings", []):
        print(f"\n[!] {w}")

    categories = result["categories"]
    unavailable = [c for c in categories.values() if c.get("unavailable")]
    if unavailable:
        print("\n[i] Nicht vergleichbar (übersprungen):")
        for c in unavailable:
            print(f"    {c['label']}: {c.get('reason') or 'fehlt in der Baseline'}")

    incomplete = [c for c in categories.values() if c.get("incomplete")]
    if incomplete:
        print("\n[i] Unvollständig verglichen (einzelne Quellen unlesbar – Einträge können fehlen):")
        for c in incomplete:
            notes = c.get("notes", [])
            more = f" (+{len(notes) - 2} weitere)" if len(notes) > 2 else ""
            print(f"    {c['label']}: {'; '.join(notes[:2])}{more}")

    summary = result["summary"]
    print(f"\nNeu: {summary['total_added']}   Verschwunden: {summary['total_removed']}\n")

    for cid, cat in categories.items():
        added = cat["added"]
        removed = cat["removed"]
        if cat.get("skipped"):
            print(f"[{cat['label']}]  {cat['skipped']} unlesbare(r) Eintrag/Einträge übersprungen")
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
    target = d.get("exe") or d.get("execute_resolved") or d.get("execute") or "<kein Pfad, Treffer über Prozessname>"
    pid = f" PID {d['pid']}" if d.get("pid") is not None else ""
    return f"[{m['type']}] {m['ioc']}  {m['where']}: {d.get('name')}{pid} ({target})"


def print_ioc_load_warnings(iocs: Dict[str, Any]) -> None:
    """Meldet IOC-Zeilen, die load_iocs() nicht zuordnen konnte."""
    unrecognized = iocs.get("unrecognized") or []
    if not unrecognized:
        return
    print(f"[!] {len(unrecognized)} IOC-Zeile(n) nicht erkannt und ignoriert:")
    for u in unrecognized[:10]:
        print(f"    Zeile {u.get('line')}: {u.get('token')}  – {u.get('reason')}")
    if len(unrecognized) > 10:
        print(f"    … und {len(unrecognized) - 10} weitere")
    print()


def print_ioc_matches(result: Dict[str, Any]) -> None:
    """Gibt das Ergebnis-Dict von match_iocs() formatiert aus."""
    counts = result["ioc_counts"]
    summary = result["summary"]

    print("\n[IOC-Abgleich]")
    print(
        f"  IOCs geladen   : sha256={counts['sha256']} md5={counts['md5']} "
        f"ip={counts['ip']} filename={counts['filename']}"
    )
    if result.get("unrecognized"):
        print(f"  Nicht erkannt  : {len(result['unrecognized'])} Zeile(n) ignoriert")
    print(f"  Dateien gehasht: {summary['files_hashed']}   Hash-Fehler: {summary['hash_errors']}")
    skipped = {
        "Netzwerkpfad": summary.get("skipped_remote", 0),
        "%VAR% unaufgelöst": summary.get("skipped_unresolved", 0),
        "relativ": summary.get("skipped_relative", 0),
        "nicht gefunden": summary.get("skipped_not_found", 0),
    }
    if any(skipped.values()):
        parts = ", ".join(f"{k}={v}" for k, v in skipped.items() if v)
        print(f"  Nicht gehasht  : {parts}")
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
    if scan_result.get("resolved_ip"):
        print(f"(aufgelöste IP: {scan_result['resolved_ip']})")
    print("=" * 60)

    print("[i] Nur Ziele scannen, für die eine Erlaubnis vorliegt (eigenes Netz/Gerät).")
    invalid = scan_result.get("invalid_parts") or []
    if invalid:
        print(f"[!] Ungültige Port-Angaben ignoriert: {', '.join(invalid)}")

    # Abbruch vor dem Scan (keine Ports, Auflösung, öffentliches Ziel):
    # dann nicht "Keine offenen Ports" behaupten
    counts = scan_result.get("counts") or {}
    if counts:
        scanned = sum(counts.get(k, 0) for k in ("open", "closed", "filtered", "error"))
    else:  # Ergebnis ohne Zustandszählung (ältere JSON-Exporte)
        scanned = 0 if scan_result.get("errors") and not scan_result.get("open_ports") \
            else len(scan_result.get("ports_requested", []))
    if scan_result.get("refused") or (scanned == 0 and scan_result.get("errors")):
        for e in scan_result.get("errors", []):
            print(f"[!] {e['error']}")
        print("Kein Scan durchgeführt.")
        return

    if scan_result.get("aborted"):
        print(f"[!] Abgebrochen (Strg+C) – Teilergebnis, {counts.get('not_scanned', 0)} Ports nicht gescannt.")
    print(f"Gescannt wurden {scanned} von {len(scan_result['ports_requested'])} Ports"
          + (f" (Timeout {scan_result['timeout']} s, {scan_result['workers']} parallel)."
             if scan_result.get("timeout") else "."))
    if counts:
        print(f"  offen: {counts.get('open', 0)}   geschlossen: {counts.get('closed', 0)}   "
              f"gefiltert/keine Antwort: {counts.get('filtered', 0)}   Fehler: {counts.get('error', 0)}")
    print(f"Offene Ports: {len(scan_result['open_ports'])}\n")

    if scan_result["open_ports"]:
        print("Offene Ports:")
        for entry in scan_result["open_ports"]:
            svc = entry["service"] or "unbekannt"
            print(f"  {entry['port']:>5}  ({svc})")
    else:
        print("Keine offenen Ports gefunden.")

    if scan_result["errors"]:
        print("\nFehler bei einigen Ports:")
        for e in scan_result["errors"][:10]:
            print(f"  Port {e['port']}: {e['error']}")
        if len(scan_result["errors"]) > 10:
            print(f"  … und {len(scan_result['errors']) - 10} weitere")


def print_discovery(result: Dict[str, Any]) -> None:
    """Gibt das Ergebnis von host_discovery.discover_hosts() aus."""
    print("=" * 60)
    print("GERÄTE-ERKENNUNG (Ping-Sweep + ARP)")
    print("=" * 60)
    if result.get("network"):
        iface = f" über {result['interface']}" if result.get("interface") else ""
        own = f" (eigene IP {result['local_ip']})" if result.get("local_ip") else ""
        print(f"Netz: {result['network']}{iface}{own}")
    for e in result.get("errors", []):
        print(f"[!] {e}")
    if result.get("refused") or not result.get("hosts_scanned"):
        print("Kein Sweep durchgeführt.")
        return
    if result.get("aborted"):
        print("[!] Abgebrochen (Strg+C) – Teilergebnis, ARP-Ergänzung entfällt.")

    s = result["summary"]
    print(f"Adressen geprüft: {result['hosts_scanned']}   aktiv: {s['alive']} "
          f"(Ping: {s['icmp']}, nur ARP: {s['arp_only']})\n")
    if not result["hosts"]:
        print("Keine aktiven Geräte gefunden.")
        return
    print(f"  {'IP':<16} {'Quelle':<7} {'TTL':>4}  MAC")
    for h in result["hosts"]:
        ttl = h["ttl"] if h["ttl"] is not None else "-"
        mark = "  (dieser Rechner)" if h.get("is_self") else ""
        print(f"  {h['ip']:<16} {h['alive_via']:<7} {ttl:>4}  {h['mac'] or '-'}{mark}")
    if s["arp_only"]:
        print("\n  Hinweis: 'arp' = antwortet nicht auf Ping (z. B. Windows-Firewall), "
              "ist aber im Netz aktiv.")


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def _fmt_endpoint(ip: str, port: Any) -> str:
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def print_capture(result: Dict[str, Any], top: int = 25) -> None:
    """Gibt das Ergebnis von traffic_capture.capture_traffic() aus."""
    print("=" * 60)
    print("NETZWERK-MITSCHNITT (nur Header)")
    print("=" * 60)
    if result.get("interface_ip"):
        print(f"Schnittstelle: {result['interface_ip']}")
    for e in result.get("errors", []):
        print(f"[!] {e}")
    if result.get("errors") and not result.get("flows"):
        print("Kein Mitschnitt durchgeführt.")
        return
    if result.get("aborted"):
        print("[!] Abgebrochen (Strg+C) – Teilergebnis.")
    s = result["summary"]
    print(f"Dauer: {result['duration_actual']} s   Pakete: {s['packets']}   "
          f"Daten: {_fmt_bytes(s['bytes'])}   Flows: {s['flows']}")
    if s["dropped_flows"]:
        print(f"[!] Flow-Limit erreicht – {s['dropped_flows']} Pakete neuer Flows nicht erfasst.")
    if s["unparsed_packets"]:
        print(f"    Nicht auswertbare Pakete: {s['unparsed_packets']}")
    print(f"[i] {result['scope_note']}")

    if s["protocols"]:
        print("\nProtokolle (Pakete): " + ", ".join(f"{k} {v}" for k, v in s["protocols"].items()))
    if s["top_peers"]:
        print("\nTop-Gegenstellen (Bytes):")
        for p in s["top_peers"]:
            print(f"  {p['ip']:<40} {_fmt_bytes(p['bytes']):>10}")
    if result["flows"]:
        print(f"\nGrößte Flows (Top {min(top, len(result['flows']))} von {len(result['flows'])}):")
        for f in result["flows"][:top]:
            print(f"  {f['proto']:<5} {_fmt_endpoint(f['src'], f['sport']):<24} -> "
                  f"{_fmt_endpoint(f['dst'], f['dport']):<24} {f['packets']:>6} Pak. {_fmt_bytes(f['bytes']):>10}")

def format_diff_entry(category_id: str, item: Dict[str, Any]) -> str:
    """Einzeilige Darstellung eines Diff-Eintrags (auch für den Datei-Report)."""
    fmt = _DIFF_FORMATTERS.get(category_id)
    return fmt(item) if fmt else str(item)


# --- Status-/Fehlermeldungen des Orchestrators --------------------------------
# systeminfo.py druckt nie selbst (Konvention: Ausgabe nur in report.py).

def print_status(text: str) -> None:
    """Fortschritts-/Startmeldung eines Modus."""
    print(f"[+] {text}\n")


def print_warning(text: str) -> None:
    print(f"[!] {text}\n")


def print_saved(kind: str, path: str) -> None:
    print(f"\n[+] {kind} gespeichert in: {path}")


def print_save_error(kind: str, path: str, error: Exception) -> None:
    print(f"\n[!] {kind} konnte nicht gespeichert werden ({path}): {error}")


_EXIT_TEXT = {
    0: "keine Befunde",
    1: "Befunde (IOC-Treffer, Veränderungen oder verdächtige Einträge) – bitte prüfen",
    2: "Fehler bei Eingabe oder Ausgabe – Ergebnis unvollständig",
}


def print_exit_summary(code: int, reasons: List[str]) -> None:
    """Abschlusszeile mit Exit-Code und Gründen (für Menschen und run.bat-Logs)."""
    detail = f" ({'; '.join(reasons)})" if reasons else ""
    print(f"\n[=] Exit-Code {code}: {_EXIT_TEXT.get(code, '?')}{detail}")
