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
from diff import compute_diff
from ioc import load_iocs, match_iocs
from port_scan import scan_ports
from report import print_diff, print_human_readable, print_ioc_matches, print_port_scan
from report_export import write_report


def _write_json(data: Any, path: str) -> None:
    """Schreibt ein Daten-Dict als JSON-Datei und meldet den Pfad."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(f"\n[+] JSON-Daten gespeichert in: {path}")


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

    # Diff-Modus: Baseline laden, aktuellen Zustand sammeln, vergleichen
    if args.diff:
        try:
            with open(args.diff, "r", encoding="utf-8") as f:
                baseline = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"[!] Baseline konnte nicht gelesen werden: {e}")
            return

        info = collect_system_info()
        result = compute_diff(baseline, info)
        print_diff(result)
        # optional den frischen Zustand als neue Baseline mitspeichern
        if args.json:
            _write_json(info, args.json)
        return

    # Standardmodus: vollständige Systemanalyse
    info = collect_system_info()
    print_human_readable(info)

    # optionaler IOC-Abgleich gegen den frisch gesammelten Zustand
    ioc_result = None
    if args.ioc:
        try:
            iocs = load_iocs(args.ioc)
        except OSError as e:
            print(f"\n[!] IOC-Datei konnte nicht gelesen werden: {e}")
        else:
            ioc_result = match_iocs(info, iocs)
            print_ioc_matches(ioc_result)

    if args.report:
        fmt = write_report(args.report, info, ioc_result=ioc_result)
        print(f"\n[+] {fmt.upper()}-Report gespeichert in: {args.report}")

    if args.json:
        _write_json(info, args.json)


if __name__ == "__main__":
    main()
