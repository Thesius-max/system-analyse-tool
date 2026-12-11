"""
port_scan.py

TCP-Connect-Portscanner (aktiv, eigener CLI-Modus – bewusst kein Collector).

- Portspezifikation wie "1-1024", "22,80,443" oder "22,80,443,1000-1100";
  ungültige Teile werden gemeldet statt still ignoriert
- Zustand je Port: open / closed / filtered (keine Antwort) / error
- Paralleles Scannen; Strg+C liefert ein Teilergebnis (`aborted`)
- Leitplanke: Nur private/Loopback-Ziele, öffentliche Adressen nur mit
  ausdrücklichem `allow_public` (CLI: --allow-public). Nur Ziele scannen, für
  die eine Erlaubnis vorliegt.
- Strukturierte Rückgabedaten (für JSON-Reports)
"""

from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

OPEN, CLOSED, FILTERED, ERROR = "open", "closed", "filtered", "error"

DEFAULT_TIMEOUT = 0.5
DEFAULT_WORKERS = 100
TIMEOUT_RANGE = (0.05, 10.0)
WORKERS_RANGE = (1, 500)

_SINGLE = re.compile(r"^[0-9]+$")
_RANGE = re.compile(r"^([0-9]+)-([0-9]+)$")


@dataclass
class PortScanResult:
    port: int
    state: str
    service: str | None
    error: str | None = None

    @property
    def is_open(self) -> bool:
        return self.state == OPEN


def parse_port_spec(spec: str) -> Tuple[List[int], List[str]]:
    """
    Wandelt eine Portspezifikation in (sortierte Ports, ungültige Teile) um.

    Nur ASCII-Ziffern ([0-9], nicht str.isdigit – int() akzeptiert auch
    z. B. arabisch-indische Ziffern). Bereiche werden vor der Schleife auf
    1–65535 begrenzt; ein Einzelport außerhalb bzw. ein Bereich ganz außerhalb
    gilt als ungültig. Typografische Striche werden normalisiert.
    """
    spec = (spec or "").strip()
    if not spec:
        return [], []

    # Typografische Striche in normales Minus umwandeln
    # (verhindert den "Gescannt wurden 0 Ports"-Bug)
    spec = spec.replace("–", "-").replace("—", "-").replace("−", "-")

    ports: set[int] = set()
    invalid: List[str] = []

    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue

        m = _RANGE.match(part)
        if m:
            start, end = sorted((int(m.group(1)), int(m.group(2))))
            # Vor der Schleife clampen, sonst iteriert z. B. "1-999999999" ewig
            start, end = max(start, 1), min(end, 65535)
            if start > end:
                invalid.append(part)
            else:
                ports.update(range(start, end + 1))
            continue

        if _SINGLE.match(part) and 1 <= int(part) <= 65535:
            ports.add(int(part))
        else:
            invalid.append(part)

    return sorted(ports), invalid


def _parse_port_spec(spec: str) -> List[int]:
    """Kompatibilität: nur die Portliste (ungültige Teile verworfen)."""
    return parse_port_spec(spec)[0]


def _clamp(value: float, bounds: Tuple[float, float]) -> float:
    return min(max(value, bounds[0]), bounds[1])


def _resolve(host: str) -> Tuple[str | None, int | None, str | None]:
    """(IP, Adressfamilie, Fehler) – getaddrinfo statt gethostbyname (IPv6)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except UnicodeError as e:
        return None, None, f"Ungültiger Hostname: {e}"
    except (socket.gaierror, OSError) as e:
        return None, None, f"Name-Auflösung fehlgeschlagen: {e}"
    if not infos:
        return None, None, "Name-Auflösung lieferte keine Adresse"
    # IPv4 bevorzugen (typischer Heimnetz-Fall), sonst erste Adresse
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    family, _type, _proto, _canon, sockaddr = infos[0]
    return sockaddr[0].split("%", 1)[0] if family == socket.AF_INET6 else sockaddr[0], family, None


def is_allowed_target(ip: str) -> bool:
    """Private, Loopback- und Link-Local-Adressen gelten als eigenes Netz."""
    addr = ipaddress.ip_address(ip)
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _scan_single_port(host: str, port: int, timeout: float, family: int = socket.AF_INET) -> PortScanResult:
    """Prüft einen einzelnen TCP-Port mit connect()."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = None
        return PortScanResult(port=port, state=OPEN, service=service)
    except ConnectionRefusedError:
        # Ziel antwortet (RST), lehnt aber ab -> Port geschlossen
        return PortScanResult(port=port, state=CLOSED, service=None)
    except (TimeoutError, socket.timeout):
        # Keine Antwort: Firewall verwirft – oder unter Windows-Loopback das
        # verzögerte RST (~2 s) bei kurzem Timeout
        return PortScanResult(port=port, state=FILTERED, service=None)
    except OSError as e:
        return PortScanResult(port=port, state=ERROR, service=None, error=str(e))


def _result(host: str, **fields: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "host": host,
        "resolved_ip": None,
        "ports_requested": [],
        "invalid_parts": [],
        "open_ports": [],
        "counts": {OPEN: 0, CLOSED: 0, FILTERED: 0, ERROR: 0, "not_scanned": 0},
        "errors": [],
        "aborted": False,
        "refused": False,
        "timeout": None,
        "workers": None,
    }
    base.update(fields)
    return base


def scan_ports(
    host: str,
    port_spec: str = "1-1024",
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = DEFAULT_WORKERS,
    allow_public: bool = False,
) -> Dict[str, Any]:
    """
    Führt einen TCP-Portscan gegen host durch.

    Rückgabeformat:
    {
        "host": str,                  # Eingabe des Nutzers
        "resolved_ip": str | None,    # IP nach Auflösung
        "ports_requested": [int, ...],
        "invalid_parts": [str, ...],  # ungültige Teile der Portangabe
        "open_ports": [ {"port": int, "service": str | None}, ... ],
        "counts": {"open", "closed", "filtered", "error", "not_scanned"},
        "errors": [ {"port": int | None, "error": str}, ... ],   # nur echte Fehler
        "aborted": bool,              # Strg+C -> Teilergebnis
        "refused": bool,              # Ziel öffentlich, ohne allow_public
        "timeout": float, "workers": int,
    }
    """
    ports, invalid = parse_port_spec(port_spec)
    timeout = _clamp(float(timeout), TIMEOUT_RANGE)
    max_workers = int(_clamp(int(max_workers), WORKERS_RANGE))

    if not ports:
        return _result(host, invalid_parts=invalid,
                       errors=[{"port": None, "error": "Keine gültigen Ports in der Spec."}])

    resolved_ip, family, err = _resolve(host)
    if err:
        return _result(host, ports_requested=ports, invalid_parts=invalid,
                       errors=[{"port": None, "error": err}])

    if not allow_public and not is_allowed_target(resolved_ip):
        return _result(host, resolved_ip=resolved_ip, ports_requested=ports, invalid_parts=invalid,
                       refused=True,
                       errors=[{"port": None, "error": "Öffentliche Adresse – Scan nur mit --allow-public "
                                                       "und nur mit Erlaubnis des Betreibers."}])

    workers = min(max_workers, len(ports)) or 1
    results: List[PortScanResult] = []
    aborted = False

    executor = ThreadPoolExecutor(max_workers=workers)
    pending: set[Future] = {
        executor.submit(_scan_single_port, resolved_ip, p, timeout, family) for p in ports
    }
    try:
        # Mit Timeout pollen statt as_completed(): so erreicht Strg+C den
        # Hauptthread auch unter Windows zeitnah
        while pending:
            done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            results.extend(f.result() for f in done)
    except KeyboardInterrupt:
        aborted = True
    finally:
        # bei Abbruch: wartende Ports verwerfen, laufende nicht abwarten
        executor.shutdown(wait=not aborted, cancel_futures=True)

    counts = {OPEN: 0, CLOSED: 0, FILTERED: 0, ERROR: 0}
    for r in results:
        counts[r.state] += 1
    counts["not_scanned"] = len(ports) - len(results)

    return _result(
        host,
        resolved_ip=resolved_ip,
        ports_requested=ports,
        invalid_parts=invalid,
        open_ports=sorted(({"port": r.port, "service": r.service} for r in results if r.is_open),
                          key=lambda x: x["port"]),
        counts=counts,
        errors=sorted(({"port": r.port, "error": r.error} for r in results if r.state == ERROR),
                      key=lambda x: x["port"]),
        aborted=aborted,
        timeout=timeout,
        workers=workers,
    )
