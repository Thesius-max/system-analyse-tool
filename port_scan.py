# port_scan.py

"""
port_scan.py

TCP-Portscanner für dein Analyse-Tool.

- Portspezifikation wie "1-1024", "22,80,443" oder "22,80,443,1000-1100"
- Paralleles Scannen mit ThreadPool
- Strukturierte Rückgabedaten (für JSON-Reports)
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class PortScanResult:
    port: int
    is_open: bool
    service: str | None
    error: str | None = None


def _parse_port_spec(spec: str) -> List[int]:
    """
    Wandelt eine Portspezifikation in eine sortierte Liste von Ports um.

    Gültige Beispiele:
    - "1-1024"
    - "22,80,443"
    - "22,80,443,1000-1010"

    Ungültige Teile werden ignoriert.
    """

    spec = spec.strip()
    if not spec:
        return []

    # Typografische Striche in normales Minus umwandeln
    # (verhindert den "Gescannt wurden 0 Ports"-Bug)
    spec = spec.replace("–", "-").replace("—", "-").replace("−", "-")

    ports: set[int] = set()

    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue

        # Bereich "x-y"
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            try:
                start = int(start_str)
                end = int(end_str)
            except ValueError:
                continue

            if start > end:
                start, end = end, start

            # Vor der Schleife clampen, sonst iteriert z. B. "1-999999999" ewig
            start = max(start, 1)
            end = min(end, 65535)

            ports.update(range(start, end + 1))

        # Einzelport
        else:
            try:
                p = int(part)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.add(p)

    return sorted(ports)


def _scan_single_port(host: str, port: int, timeout: float) -> PortScanResult:
    """
    Prüft einen einzelnen TCP-Port mit connect().
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = None
            return PortScanResult(port=port, is_open=True, service=service)
    except ConnectionRefusedError:
        # Ziel antwortet, lehnt aber ab -> Port geschlossen
        return PortScanResult(port=port, is_open=False, service=None)
    except OSError as e:
        # Timeout, Netzwerkfehler etc.
        return PortScanResult(port=port, is_open=False, service=None, error=str(e))


def scan_ports(
    host: str,
    port_spec: str = "1-1024",
    *,
    timeout: float = 0.5,
    max_workers: int = 100,
) -> Dict[str, Any]:
    """
    Führt einen TCP-Portscan gegen host durch.

    Rückgabeformat:
    {
        "host": str,           # was der Nutzer eingegeben hat
        "resolved_ip": str,    # IP nach DNS-Auflösung
        "ports_requested": [int, ...],
        "open_ports": [
            {"port": int, "service": str | None},
            ...
        ],
        "errors": [
            {"port": int | None, "error": str},
            ...
        ],
    }
    """

    ports = _parse_port_spec(port_spec)

    if not ports:
        return {
            "host": host,
            "resolved_ip": None,
            "ports_requested": [],
            "open_ports": [],
            "errors": [
                {"port": None, "error": "Keine gültigen Ports in der Spec."}
            ],
        }

    # Host auflösen
    try:
        resolved_ip = socket.gethostbyname(host)
    except socket.gaierror as e:
        return {
            "host": host,
            "resolved_ip": None,
            "ports_requested": ports,
            "open_ports": [],
            "errors": [
                {"port": None, "error": f"Name-Auflösung fehlgeschlagen: {e}"}
            ],
        }

    workers = min(max_workers, len(ports)) or 1

    results: List[PortScanResult] = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_port = {
            executor.submit(_scan_single_port, resolved_ip, p, timeout): p
            for p in ports
        }

        for future in as_completed(future_to_port):
            results.append(future.result())

    open_ports = [
        {"port": r.port, "service": r.service}
        for r in results
        if r.is_open
    ]
    errors = [
        {"port": r.port, "error": r.error}
        for r in results
        if r.error is not None
    ]

    open_ports.sort(key=lambda x: x["port"])

    return {
        "host": host,
        "resolved_ip": resolved_ip,
        "ports_requested": ports,
        "open_ports": open_ports,
        "errors": errors,
    }
