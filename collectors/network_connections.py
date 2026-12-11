"""
Netzwerkverbindungen mit zugehörigem Prozess.

IR-relevant: verknüpft offene Sockets mit der besitzenden PID/dem Prozess, um
unerwartete Listener (mögliche Backdoors) und aktive ausgehende Verbindungen
(mögliche C2-Beacons) sichtbar zu machen.

Hinweis: Die vollständige Zuordnung fremder Prozesse erfordert i. d. R.
erhöhte Rechte. Ohne Admin können einzelne Verbindungen `pid=None` haben oder
ganz fehlen – das wird in `summary.without_process` bzw. `errors` gemeldet,
statt still zu verschwinden.
"""

import socket
from typing import Any, Dict, List

import psutil


_FAMILY_NAMES = {
    socket.AF_INET: "IPv4",
    socket.AF_INET6: "IPv6",
}


def _proto_name(family: int, kind: int) -> str:
    """Kombiniert Socket-Familie und -Typ zu 'TCP'/'UDP'/'TCP6'/'UDP6'."""
    if kind == socket.SOCK_STREAM:
        base = "TCP"
    elif kind == socket.SOCK_DGRAM:
        base = "UDP"
    else:
        base = str(kind)

    if family == socket.AF_INET6:
        base += "6"

    return base


def _addr_parts(addr: Any) -> tuple[str | None, int | None]:
    """Zerlegt ein psutil-addr(ip, port)-Tuple; leeres Tuple -> (None, None)."""
    if not addr:
        return None, None
    return addr.ip, addr.port


def _is_listening(c: Dict[str, Any]) -> bool:
    """
    TCP: Status LISTEN. UDP kennt keinen Verbindungsstatus (psutil: NONE) –
    ein UDP-Socket ohne Gegenstelle ist ein Listener (z. B. DNS, mDNS, aber
    auch UDP-Backdoors), sonst blieben UDP-Listener unsichtbar.
    """
    if c["status"] == psutil.CONN_LISTEN:
        return True
    return (
        c["proto"].startswith("UDP")
        and c["status"] == psutil.CONN_NONE
        and c["remote_address"] is None
    )


def _build_pid_index() -> Dict[int, Dict[str, Any]]:
    """
    Einmalige PID -> Prozess-Zuordnung.

    Vermeidet einen psutil.Process()-Lookup pro Verbindung (langsam + race-anfällig).
    """
    index: Dict[int, Dict[str, Any]] = {}
    for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
        try:
            info = proc.info
            index[info["pid"]] = {
                "name": info.get("name"),
                "exe": info.get("exe"),
                "username": info.get("username"),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return index


def get_network_connections() -> Dict[str, Any]:
    """
    Liefert offene Netzwerkverbindungen, angereichert um Prozessinfos.

    Rückgabeformat:
    {
        "all":         [ {pid, process, exe, username, proto, family,
                          local_address, local_port, remote_address,
                          remote_port, status}, ... ],
        "listening":   [ ... TCP mit Status LISTEN + UDP ohne Gegenstelle ... ],
        "established": [ ... Teilmenge mit Status ESTABLISHED ... ],
        "summary":     { total, listening_count, established_count,
                         without_process },
        "errors":      [ {source, error, msg, category, total}, ... ],
    }
    """
    try:
        raw = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return {
            "all": [],
            "listening": [],
            "established": [],
            "summary": {
                "total": 0,
                "listening_count": 0,
                "established_count": 0,
                "without_process": 0,
            },
            "errors": [
                {
                    "source": "net_connections",
                    "error": "AccessDenied",
                    "msg": "Verbindungen konnten nicht gelesen werden "
                           "(erhöhte Rechte nötig).",
                    # Diff: Lauschende Sockets nicht vergleichbar
                    "category": "listening",
                    "total": True,
                }
            ],
        }

    pid_index = _build_pid_index()

    connections: List[Dict[str, Any]] = []
    without_process = 0

    for c in raw:
        local_ip, local_port = _addr_parts(c.laddr)
        remote_ip, remote_port = _addr_parts(c.raddr)

        proc = pid_index.get(c.pid) if c.pid is not None else None
        if proc is None:
            without_process += 1

        connections.append(
            {
                "pid": c.pid,
                "process": proc["name"] if proc else None,
                "exe": proc["exe"] if proc else None,
                "username": proc["username"] if proc else None,
                "proto": _proto_name(c.family, c.type),
                "family": _FAMILY_NAMES.get(c.family, str(c.family)),
                "local_address": local_ip,
                "local_port": local_port,
                "remote_address": remote_ip,
                "remote_port": remote_port,
                "status": c.status,
            }
        )

    listening = [c for c in connections if _is_listening(c)]
    established = [c for c in connections if c["status"] == psutil.CONN_ESTABLISHED]

    listening.sort(key=lambda c: (c["local_port"] or 0))
    established.sort(
        key=lambda c: (c["remote_address"] or "", c["remote_port"] or 0)
    )

    return {
        "all": connections,
        "listening": listening,
        "established": established,
        "summary": {
            "total": len(connections),
            "listening_count": len(listening),
            "established_count": len(established),
            "without_process": without_process,
        },
        "errors": [],
    }
