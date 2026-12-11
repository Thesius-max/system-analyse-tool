"""
traffic_capture.py

Mitschnitt des IP-Datenverkehrs auf einer lokalen Schnittstelle (eigener
CLI-Modus, bewusst kein Collector).

Technik: Windows-Raw-Socket mit SIO_RCVALL (nur stdlib, kein Npcap). Das
erfordert Administratorrechte; ohne sie wird ein strukturierter Fehler
geliefert. Andere Betriebssysteme: „nicht unterstützt".

Datenschutz/Umfang:
- Es werden **nur Header** ausgewertet (IP, TCP/UDP-Ports, ICMP-Typ) und zu
  Flows aggregiert (src, dst, proto, sport, dport -> Pakete, Bytes).
  Nutzdaten werden weder gespeichert noch ausgegeben.
- Was sichtbar ist: der Verkehr **dieses Rechners** plus Broadcast/Multicast
  im Segment. In einem geswitchten LAN/WLAN sieht keine Netzwerkkarte den
  Unicast-Verkehr anderer Geräte – dafür braucht es Port-Mirroring am
  Switch/Router. Abfangen per ARP-Spoofing o. Ä. ist bewusst nicht enthalten.
- Begrenzte Dauer, begrenzte Flow-Anzahl (Überzählige werden gezählt),
  Strg+C liefert ein Teilergebnis.
"""

from __future__ import annotations

import ipaddress
import platform
import socket
import struct
import time
from typing import Any, Dict, Tuple

MAX_DURATION = 3600
MAX_FLOWS = 5000

PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


def parse_ipv4_packet(data: bytes) -> Dict[str, Any] | None:
    """
    Reiner Header-Parser (keine Seiteneffekte). Liefert None bei kaputten
    oder abgeschnittenen Paketen.

    {src, dst, proto, proto_name, length, sport, dport, icmp_type}
    """
    if len(data) < 20:
        return None
    version_ihl = data[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or ihl > len(data):
        return None

    total_length, = struct.unpack("!H", data[2:4])
    flags_frag, = struct.unpack("!H", data[6:8])
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    # Angegebene Länge auf die tatsächlich empfangenen Bytes begrenzen
    length = min(total_length, len(data)) if total_length >= ihl else len(data)

    pkt: Dict[str, Any] = {
        "src": src, "dst": dst, "proto": proto,
        "proto_name": PROTO_NAMES.get(proto, str(proto)),
        "length": length, "sport": None, "dport": None, "icmp_type": None,
    }

    # Ports/Typ stehen nur im ersten Fragment
    if flags_frag & 0x1FFF:
        return pkt
    l4 = data[ihl:length]
    if proto in (6, 17) and len(l4) >= 4:
        pkt["sport"], pkt["dport"] = struct.unpack("!HH", l4[:4])
    elif proto == 1 and len(l4) >= 1:
        pkt["icmp_type"] = l4[0]
    return pkt


def _flow_key(p: Dict[str, Any]) -> Tuple:
    return (p["src"], p["dst"], p["proto_name"], p["sport"], p["dport"])


class FlowTable:
    """Aggregiert Pakete zu Flows mit Obergrenze."""

    def __init__(self, max_flows: int = MAX_FLOWS):
        self.max_flows = max_flows
        self.flows: Dict[Tuple, Dict[str, Any]] = {}
        self.packets = 0
        self.bytes = 0
        self.dropped_flows = 0
        self.unparsed = 0

    def add(self, data: bytes, now: float) -> None:
        p = parse_ipv4_packet(data)
        if p is None:
            self.unparsed += 1
            return
        self.packets += 1
        self.bytes += p["length"]
        key = _flow_key(p)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.max_flows:
                self.dropped_flows += 1
                return
            flow = self.flows[key] = {
                "src": p["src"], "dst": p["dst"], "proto": p["proto_name"],
                "sport": p["sport"], "dport": p["dport"],
                "packets": 0, "bytes": 0, "first_seen": now, "last_seen": now,
            }
        flow["packets"] += 1
        flow["bytes"] += p["length"]
        flow["last_seen"] = now

    def as_list(self) -> list:
        return sorted(self.flows.values(), key=lambda f: f["bytes"], reverse=True)


def _summarize(table: FlowTable, local_ip: str | None) -> Dict[str, Any]:
    protos: Dict[str, int] = {}
    peers: Dict[str, int] = {}
    for f in table.flows.values():
        protos[f["proto"]] = protos.get(f["proto"], 0) + f["packets"]
        for ip in (f["src"], f["dst"]):
            if ip != local_ip:
                peers[ip] = peers.get(ip, 0) + f["bytes"]
    top_peers = sorted(peers.items(), key=lambda kv: kv[1], reverse=True)[:10]
    return {
        "packets": table.packets,
        "bytes": table.bytes,
        "flows": len(table.flows),
        "dropped_flows": table.dropped_flows,
        "unparsed_packets": table.unparsed,
        "protocols": dict(sorted(protos.items(), key=lambda kv: kv[1], reverse=True)),
        "top_peers": [{"ip": ip, "bytes": b} for ip, b in top_peers],
    }


def _result(**fields: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "supported": True, "interface_ip": None, "duration_requested": None,
        "duration_actual": 0.0, "aborted": False, "flows": [],
        "summary": _summarize(FlowTable(), None), "errors": [],
        "scope_note": ("Nur Verkehr dieses Rechners sowie Broadcast/Multicast; "
                       "fremder Unicast-Verkehr braucht Port-Mirroring am Switch/Router."),
    }
    base.update(fields)
    return base


def _default_interface_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # sendet nichts, legt nur die Route fest
            return s.getsockname()[0]
    except OSError:
        return None


def capture_traffic(duration: float, interface_ip: str | None = None,
                    max_flows: int = MAX_FLOWS) -> Dict[str, Any]:
    """Schneidet `duration` Sekunden IPv4-Header auf der Schnittstelle mit."""
    duration = float(min(max(duration, 1), MAX_DURATION))

    if platform.system() != "Windows" or not hasattr(socket, "SIO_RCVALL"):
        return _result(supported=False, duration_requested=duration,
                       errors=["Mitschnitt nur unter Windows unterstützt (Raw-Socket mit SIO_RCVALL)."])

    if interface_ip:
        try:
            addr = ipaddress.ip_address(interface_ip)
        except ValueError:
            return _result(duration_requested=duration, errors=[f"Ungültige Schnittstellen-IP '{interface_ip}'."])
        if addr.version != 4:
            return _result(duration_requested=duration, errors=["Nur IPv4-Schnittstellen werden unterstützt."])
        interface_ip = str(addr)
    else:
        interface_ip = _default_interface_ip()
        if not interface_ip:
            return _result(duration_requested=duration, errors=["Keine Schnittstelle mit Standardroute gefunden."])

    table = FlowTable(max_flows)
    start = time.monotonic()
    aborted = False
    sock = None
    rcvall_on = False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((interface_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        rcvall_on = True
        sock.settimeout(0.5)  # kurz, damit Strg+C und Dauer greifen
        deadline = start + duration
        while time.monotonic() < deadline:
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            table.add(data, round(time.monotonic() - start, 3))
    except KeyboardInterrupt:
        aborted = True
    except PermissionError:
        return _result(interface_ip=interface_ip, duration_requested=duration,
                       errors=["Administratorrechte nötig (Raw-Socket) – Konsole als Administrator starten."])
    except OSError as e:
        if getattr(e, "winerror", None) == 10013:
            return _result(interface_ip=interface_ip, duration_requested=duration,
                           errors=["Administratorrechte nötig (Raw-Socket) – Konsole als Administrator starten."])
        return _result(interface_ip=interface_ip, duration_requested=duration,
                       errors=[f"Mitschnitt fehlgeschlagen: {type(e).__name__}: {e}"])
    finally:
        if sock is not None:
            if rcvall_on:
                try:
                    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except OSError:
                    pass
            sock.close()

    return _result(
        interface_ip=interface_ip,
        duration_requested=duration,
        duration_actual=round(time.monotonic() - start, 1),
        aborted=aborted,
        flows=table.as_list(),
        summary=_summarize(table, interface_ip),
    )
