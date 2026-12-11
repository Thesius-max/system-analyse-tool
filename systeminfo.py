# systeminfo.py
#
# CLI-Einstiegspunkt des System-Analyse-Tools.
# Orchestriert nur: Argumente parsen, Collector/Scanner aufrufen, Ausgabe +
# optionaler JSON-Export. Die eigentliche Logik liegt in:
#   - collectors/   (passive Host-Datensammler)
#   - port_scan.py  (aktiver TCP-Portscan)
#   - report.py     (formatierte Ausgabe)
#
# Benötigte Drittanbieter-Module:
#   pip install psutil py-cpuinfo nvidia-ml-py
#
# Nutzung im Terminal:
# python systeminfo.py / Nur Systemanalyse
# python systeminfo.py --json baseline.json / Analyse + Snapshot speichern
# python systeminfo.py --diff baseline.json / Aktuellen Zustand gegen Snapshot vergleichen
# python systeminfo.py --ioc iocs.txt / Snapshot gegen IOC-Liste abgleichen
# python systeminfo.py --report report.md / Report als Markdown speichern (.html -> HTML)
# python systeminfo.py --scan-ports [IP-Adresse] / Scannt Default-Ports 1-1024
# python systeminfo.py --scan-ports [IP-Adresse] --ports [Ports eingeben] / Custom-Portliste

import argparse
import json
import sys
from typing import Any

from collectors import collect_system_info
from diff import compute_diff, load_baseline
from ioc import load_iocs, match_iocs
from port_scan import scan_ports
from report import (
    print_diff,
    print_human_readable,
    print_ioc_load_warnings,
    print_ioc_matches,
    print_port_scan,
)
from report_export import write_report, write_text_atomic


def _write_json(data: Any, path: str) -> bool:
    """Schreibt ein Daten-Dict atomar als JSON-Datei; Fehler werden gemeldet, nicht geworfen."""
    try:
        write_text_atomic(path, json.dumps(data, indent=2))
    except (OSError, TypeError, ValueError) as e:
        print(f"\n[!] JSON konnte nicht gespeichert werden ({path}): {e}")
        return False
    print(f"\n[+] JSON-Daten gespeichert in: {path}")
    return True


def _write_report(path: str, info: Any, ioc_result: Any) -> bool:
    """Schreibt den Datei-Report; Fehler werden gemeldet, nicht geworfen."""
    try:
        fmt = write_report(path, info, ioc_result=ioc_result)
    except OSError as e:
        print(f"\n[!] Report konnte nicht gespeichert werden ({path}): {e}")
        return False
    print(f"\n[+] {fmt.upper()}-Report gespeichert in: {path}")
    return True


def main() -> None:
    """CLI-Einstiegspunkt: Ausgabe + optionaler JSON-Export."""
    # Fremdstrings (Registry, Cmdlines) dürfen bei umgeleiteter Ausgabe bzw.
    # nicht-UTF-8-Konsole nie einen UnicodeEncodeError auslösen.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(
        description="Einfaches System-Analyse-Tool (CPU, RAM, Disk, Netzwerk, GPU)."
    )
    parser.add_argument(
        "--json",
        metavar="DATEI",
        help="Speichere die Daten als JSON-Datei.",
    )
    parser.add_argument(
        "--diff",
        metavar="BASELINE",
        help="Vergleiche den aktuellen Zustand gegen einen JSON-Snapshot (Baseline).",
    )
    parser.add_argument(
        "--ioc",
        metavar="DATEI",
        help="Gleiche den aktuellen Zustand gegen eine IOC-Liste ab (Hash/IP/Dateiname).",
    )
    parser.add_argument(
        "--report",
        metavar="DATEI",
        help="Schreibe einen IR-Report; Format per Endung (.md -> Markdown, .html -> HTML).",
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
        print(f"[+] Starte Portscan für Host: {args.scan_ports} (Ports: {args.ports})\n")
        scan_result = scan_ports(args.scan_ports, port_spec=args.ports)
        print_port_scan(scan_result)
        if args.json:
            _write_json(scan_result, args.json)
        return

    # Diff-Modus: Baseline laden, aktuellen Zustand sammeln, vergleichen.
    # Baseline zuerst prüfen – ohne gültige Baseline ist der Lauf sinnlos.
    if args.diff:
        try:
            baseline = load_baseline(args.diff)
        except (OSError, ValueError) as e:
            print(f"[!] Baseline konnte nicht gelesen werden: {e}")
            return

        info = collect_system_info()
        # optional den frischen Zustand als neue Baseline sichern – vor der
        # Ausgabe, damit er auch bei einem Darstellungsfehler erhalten bleibt
        if args.json:
            _write_json(info, args.json)
        result = compute_diff(baseline, info)
        print_diff(result)
        return

    # Standardmodus: vollständige Systemanalyse.
    # IOC-Liste vor dem (langsamen) Sammeln laden. Ist sie unlesbar, wird
    # gewarnt und ohne IOC-Abgleich weitergesammelt: run.bat übergibt --ioc
    # automatisch, eine kaputte iocs.txt darf die Sicherung nicht verhindern.
    iocs = None
    if args.ioc:
        try:
            iocs = load_iocs(args.ioc)
            print_ioc_load_warnings(iocs)
        except (OSError, ValueError) as e:
            print(f"[!] IOC-Datei konnte nicht gelesen werden, IOC-Abgleich entfällt: {e}\n")

    info = collect_system_info()

    # Beweissicherung zuerst: JSON vor jeder Ausgabe/Auswertung schreiben
    if args.json:
        _write_json(info, args.json)

    print_human_readable(info)

    # optionaler IOC-Abgleich gegen den frisch gesammelten Zustand
    ioc_result = None
    if iocs is not None:
        ioc_result = match_iocs(info, iocs)
        print_ioc_matches(ioc_result)

    if args.report:
        _write_report(args.report, info, ioc_result)


if __name__ == "__main__":
    main()
