# systeminfo.py
#
# CLI-Einstiegspunkt des System-Analyse-Tools.
# Orchestriert nur: Argumente parsen, Collector/Scanner aufrufen, Ausgabe +
# optionaler JSON-/Report-Export anstoßen, Exit-Code bestimmen. Die
# eigentliche Logik liegt in:
#   - collectors/   (passive Host-Datensammler)
#   - diff.py, ioc.py (Analyse)
#   - port_scan.py, host_discovery.py, traffic_capture.py (aktive Netzwerk-Modi)
#   - report.py     (Terminal-Ausgabe), report_export.py (Datei-Report)
#
# Abhängigkeiten: siehe requirements.txt (py -m pip install -r requirements.txt)
#
# Nutzung im Terminal:
# py systeminfo.py / Nur Systemanalyse
# py systeminfo.py --json baseline.json / Analyse + Snapshot speichern
# py systeminfo.py --diff baseline.json / Aktuellen Zustand gegen Snapshot vergleichen
# py systeminfo.py --diff baseline.json --report diff.html / Diff als Report
# py systeminfo.py --ioc iocs.txt / Snapshot gegen IOC-Liste abgleichen
# py systeminfo.py --report report.md / Report als Markdown speichern (.html -> HTML)
# py systeminfo.py --scan-ports [IP-Adresse] / Scannt Default-Ports 1-1024
# py systeminfo.py --scan-ports [IP-Adresse] --ports [Ports eingeben] / Custom-Portliste
# py systeminfo.py --discover [CIDR] / Aktive Geräte im lokalen Netz (Ping + ARP)
# py systeminfo.py --capture 30 / 30 s Netzwerk-Header mitschneiden (Admin)
#
# Exit-Codes: 0 = keine Befunde, 1 = Befunde (IOC-Treffer, Diff-Änderungen,
# verdächtige Einträge), 2 = Eingabe-/Schreibfehler oder unvollständiger Lauf.
# 2 hat Vorrang vor 1.
#
# Scan, Discovery und Mitschnitt erzeugen Netzwerkverkehr bzw. lesen ihn mit:
# nur im eigenen Netz oder mit Erlaubnis des Betreibers verwenden.

import argparse
import json
import os
import sys
from typing import Any, List

from collectors import collect_system_info
from diff import compute_diff, load_baseline
from host_discovery import discover_hosts
from ioc import load_iocs, match_iocs
from port_scan import DEFAULT_TIMEOUT, DEFAULT_WORKERS, scan_ports
from report import (
    print_capture,
    print_diff,
    print_discovery,
    print_exit_summary,
    print_human_readable,
    print_ioc_load_warnings,
    print_ioc_matches,
    print_port_scan,
    print_save_error,
    print_saved,
    print_status,
    print_warning,
)
from report_export import write_report, write_text_atomic
from traffic_capture import capture_traffic

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
DEFAULT_PORTS = "1-1024"


class _Outcome:
    """Sammelt Befunde/Fehler eines Laufs und leitet den Exit-Code ab."""

    def __init__(self) -> None:
        self.findings: List[str] = []
        self.errors: List[str] = []

    def finding(self, reason: str) -> None:
        self.findings.append(reason)

    def error(self, reason: str) -> None:
        self.errors.append(reason)

    @property
    def code(self) -> int:
        if self.errors:
            return EXIT_ERROR
        return EXIT_FINDINGS if self.findings else EXIT_OK

    def finish(self) -> int:
        print_exit_summary(self.code, self.errors + self.findings)
        return self.code


def _write_json(data: Any, path: str, outcome: _Outcome) -> None:
    """Schreibt ein Daten-Dict atomar als JSON-Datei; Fehler werden gemeldet, nicht geworfen."""
    try:
        write_text_atomic(path, json.dumps(data, indent=2))
    except (OSError, TypeError, ValueError) as e:
        print_save_error("JSON", path, e)
        outcome.error("JSON nicht gespeichert")
        return
    print_saved("JSON-Daten", path)


def _write_report(path: str, info: Any, outcome: _Outcome, ioc_result: Any = None,
                  diff_result: Any = None) -> None:
    """Schreibt den Datei-Report; Fehler werden gemeldet, nicht geworfen."""
    try:
        fmt = write_report(path, info, ioc_result=ioc_result, diff_result=diff_result)
    except OSError as e:
        print_save_error("Report", path, e)
        outcome.error("Report nicht gespeichert")
        return
    print_saved(f"{fmt.upper()}-Report", path)


def _same_file(a: str, b: str) -> bool:
    """True, wenn beide Pfade auf dieselbe (existierende) Datei zeigen."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        # Ziel existiert (noch) nicht -> kann nicht die Baseline sein
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="System-Analyse-Tool (Systeminfos, Persistenz, Diff, IOC, Netzwerk-Modi).",
        epilog="Exit-Codes: 0 = keine Befunde, 1 = Befunde, 2 = Fehler/unvollständig.",
    )
    parser.add_argument("--json", metavar="DATEI", help="Speichere die Daten als JSON-Datei.")
    parser.add_argument(
        "--ioc",
        metavar="DATEI",
        help="Gleiche den aktuellen Zustand gegen eine IOC-Liste ab (Hash/IP/Dateiname). Nur Standardmodus.",
    )
    parser.add_argument(
        "--report",
        metavar="DATEI",
        help="Schreibe einen IR-Report; Format per Endung (.md -> Markdown, .html -> HTML). "
             "Standard- und Diff-Modus.",
    )

    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--diff",
        metavar="BASELINE",
        help="Vergleiche den aktuellen Zustand gegen einen JSON-Snapshot (Baseline).",
    )
    modes.add_argument(
        "--scan-ports",
        metavar="HOST",
        help="TCP-Portscan gegen HOST (nur private Ziele, sonst --allow-public).",
    )
    modes.add_argument(
        "--discover",
        nargs="?",
        const="auto",
        metavar="CIDR",
        help="Aktive Geräte im lokalen Netz per Ping-Sweep + ARP finden "
             "(ohne CIDR: Netz der Standardroute; nur private Netze, max. 1024 Adressen).",
    )
    modes.add_argument(
        "--capture",
        type=float,
        metavar="SEKUNDEN",
        help="IP-Verkehr dieser Schnittstelle SEKUNDEN lang mitschneiden "
             "(nur Header, Windows, Adminrechte).",
    )

    # Optionen einzelner Modi: Standard None, damit erkennbar ist, ob sie
    # ausdrücklich gesetzt wurden (sonst würden sie still ignoriert)
    parser.add_argument(
        "--ports",
        help=f"Portscan: Ports, z.B. '1-1024' oder '22,80,443' oder Kombinationen (Standard {DEFAULT_PORTS}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        help=f"Portscan: Timeout je Port in Sekunden (Standard {DEFAULT_TIMEOUT}, 0.05–10).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        help=f"Portscan: parallele Verbindungen (Standard {DEFAULT_WORKERS}, 1–500).",
    )
    parser.add_argument(
        "--allow-public",
        action="store_true",
        help="Portscan auch gegen öffentliche Adressen erlauben (nur mit Erlaubnis des Betreibers!).",
    )
    parser.add_argument(
        "--interface",
        metavar="IP",
        help="Mitschnitt: lokale IPv4 der Schnittstelle (Standard: Schnittstelle der Standardroute).",
    )
    return parser


def _validate(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Unverträgliche Kombinationen ablehnen statt still zu ignorieren (Exit 2)."""
    network_mode = bool(args.scan_ports or args.discover or args.capture is not None)

    if not args.scan_ports:
        for opt, value in (("--ports", args.ports), ("--timeout", args.timeout),
                           ("--workers", args.workers), ("--allow-public", args.allow_public or None)):
            if value is not None:
                parser.error(f"{opt} gilt nur zusammen mit --scan-ports")
    if args.interface is not None and args.capture is None:
        parser.error("--interface gilt nur zusammen mit --capture")
    if args.ioc and (network_mode or args.diff):
        parser.error("--ioc gilt nur für die Systemanalyse (Standardmodus)")
    if args.report and network_mode:
        parser.error("--report gilt nur für Systemanalyse und --diff")
    if args.diff and args.json and _same_file(args.diff, args.json):
        parser.error("--json würde die Baseline überschreiben – bitte einen anderen Dateinamen wählen")
    if args.diff and args.report and _same_file(args.diff, args.report):
        parser.error("--report würde die Baseline überschreiben")


def _run_port_scan(args: argparse.Namespace, outcome: _Outcome) -> None:
    ports = args.ports or DEFAULT_PORTS
    print_status(f"Starte Portscan für Host: {args.scan_ports} (Ports: {ports})")
    result = scan_ports(
        args.scan_ports,
        port_spec=ports,
        timeout=DEFAULT_TIMEOUT if args.timeout is None else args.timeout,
        max_workers=DEFAULT_WORKERS if args.workers is None else args.workers,
        allow_public=args.allow_public,
    )
    print_port_scan(result)
    counts = result.get("counts", {})
    scanned = sum(counts.get(k, 0) for k in ("open", "closed", "filtered", "error"))
    if result.get("refused"):
        outcome.error("Ziel abgelehnt")
    elif not scanned and not result.get("aborted"):
        outcome.error("Scan nicht durchgeführt")
    if result.get("invalid_parts"):
        outcome.error("ungültige Port-Angaben")
    if result.get("aborted"):
        outcome.error("abgebrochen")
    if args.json:
        _write_json(result, args.json, outcome)


def _run_discovery(args: argparse.Namespace, outcome: _Outcome) -> None:
    cidr = None if args.discover == "auto" else args.discover
    print_status("Starte Geräte-Erkennung (Strg+C bricht ab) …")
    result = discover_hosts(cidr)
    print_discovery(result)
    if result.get("refused") or not result.get("hosts_scanned"):
        outcome.error("Sweep nicht durchgeführt")
    elif result.get("errors"):
        outcome.error("unvollständig")
    if result.get("aborted"):
        outcome.error("abgebrochen")
    if args.json:
        _write_json(result, args.json, outcome)


def _run_capture(args: argparse.Namespace, outcome: _Outcome) -> None:
    print_status(f"Schneide {args.capture:g} s Netzwerkverkehr mit (nur Header, Strg+C beendet) …")
    result = capture_traffic(args.capture, interface_ip=args.interface)
    print_capture(result)
    if result.get("errors"):
        outcome.error("Mitschnitt nicht durchgeführt")
    if args.json:
        _write_json(result, args.json, outcome)


def _record_suspicious(info: Any, outcome: _Outcome) -> None:
    n = (info.get("processes", {}).get("summary", {}).get("suspicious_count", 0)
         + info.get("persistence", {}).get("summary", {}).get("suspicious_count", 0))
    if n:
        outcome.finding(f"{n} verdächtige Einträge")
    if info.get("collector_errors"):
        outcome.error(f"{len(info['collector_errors'])} Collector-Fehler")


def _run_diff(args: argparse.Namespace, outcome: _Outcome) -> None:
    # Baseline zuerst prüfen – ohne gültige Baseline ist der Lauf sinnlos
    try:
        baseline = load_baseline(args.diff)
    except (OSError, ValueError) as e:
        print_warning(f"Baseline konnte nicht gelesen werden: {e}")
        outcome.error("Baseline unlesbar")
        return

    info = collect_system_info()
    # optional den frischen Zustand als neue Baseline sichern – vor der
    # Ausgabe, damit er auch bei einem Darstellungsfehler erhalten bleibt
    if args.json:
        _write_json(info, args.json, outcome)
    result = compute_diff(baseline, info)
    print_diff(result)

    summary = result.get("summary", {})
    changes = summary.get("total_added", 0) + summary.get("total_removed", 0)
    if changes:
        outcome.finding(f"{changes} Veränderungen")
    if info.get("collector_errors"):
        outcome.error(f"{len(info['collector_errors'])} Collector-Fehler")

    if args.report:
        _write_report(args.report, info, outcome, diff_result=result)


def _run_analysis(args: argparse.Namespace, outcome: _Outcome) -> None:
    # IOC-Liste vor dem (langsamen) Sammeln laden. Ist sie unlesbar, wird
    # gewarnt und ohne IOC-Abgleich weitergesammelt: run.bat übergibt --ioc
    # automatisch, eine kaputte iocs.txt darf die Sicherung nicht verhindern.
    iocs = None
    if args.ioc:
        try:
            iocs = load_iocs(args.ioc)
            print_ioc_load_warnings(iocs)
        except (OSError, ValueError) as e:
            print_warning(f"IOC-Datei konnte nicht gelesen werden, IOC-Abgleich entfällt: {e}")
            outcome.error("IOC-Datei unlesbar")

    info = collect_system_info()

    # Beweissicherung zuerst: JSON vor jeder Ausgabe/Auswertung schreiben
    if args.json:
        _write_json(info, args.json, outcome)

    print_human_readable(info)
    _record_suspicious(info, outcome)

    # optionaler IOC-Abgleich gegen den frisch gesammelten Zustand
    ioc_result = None
    if iocs is not None:
        ioc_result = match_iocs(info, iocs)
        print_ioc_matches(ioc_result)
        hits = ioc_result.get("summary", {}).get("total_matches", 0)
        if hits:
            outcome.finding(f"{hits} IOC-Treffer")

    if args.report:
        _write_report(args.report, info, outcome, ioc_result=ioc_result)


def main(argv: List[str] | None = None) -> int:
    """CLI-Einstiegspunkt; gibt den Exit-Code zurück (0/1/2)."""
    # Fremdstrings (Registry, Cmdlines) dürfen bei umgeleiteter Ausgabe bzw.
    # nicht-UTF-8-Konsole nie einen UnicodeEncodeError auslösen.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    parser = _build_parser()
    args = parser.parse_args(argv)
    _validate(parser, args)

    outcome = _Outcome()
    if args.scan_ports:
        _run_port_scan(args, outcome)
    elif args.discover:
        _run_discovery(args, outcome)
    elif args.capture is not None:
        _run_capture(args, outcome)
    elif args.diff:
        _run_diff(args, outcome)
    else:
        _run_analysis(args, outcome)
    return outcome.finish()


if __name__ == "__main__":
    sys.exit(main())
