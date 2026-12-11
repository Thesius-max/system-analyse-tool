"""
host_discovery.py

Aktive Geräte-Erkennung im eigenen lokalen Netz (eigener CLI-Modus, bewusst
kein Collector – erzeugt Netzwerkverkehr).

Ablauf:
1. Zielnetz bestimmen: explizit per CIDR oder automatisch das Netz der
   Schnittstelle mit der Standardroute (ermittelt über einen verbundenen
   UDP-Socket – das sendet kein einziges Paket).
2. Ping-Sweep (ICMP Echo über das System-`ping`, parallel). Lebend ist ein
   Host nur, wenn eine echte Antwort mit `TTL=` kommt – „Zielhost nicht
   erreichbar" vom Gateway hat unter Windows ebenfalls Exitcode 0.
3. ARP-Ergänzung: Windows-Rechner blocken ICMP-Echo standardmäßig. Nach dem
   Sweep wird die lokale ARP-Tabelle (`arp -a`, kein Netzverkehr) gelesen;
   dynamische Einträge im Zielnetz zählen als aktiv (Quelle `arp`).

Leitplanken: nur private Netze (RFC 1918, ULA, Link-Local), höchstens
MAX_HOSTS Adressen, jede IP vor der Übergabe an `ping` per `ipaddress`
validiert, kein shell=True.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Any, Dict, List, Tuple

import psutil

MAX_HOSTS = 1024
MAX_WORKERS = 64
DEFAULT_PING_TIMEOUT_MS = 800

# "Antwort von 192.168.1.1: Bytes=32 Zeit=3ms TTL=64" / "... ttl=64 time=3 ms"
_TTL = re.compile(r"\bTTL[=:]\s*\d+", re.IGNORECASE)
# arp -a (sprachunabhängig): "  192.168.1.1      aa-bb-cc-dd-ee-ff     dynamisch"
_ARP_LINE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}(?:[-:][0-9a-f]{2}){5})\s+(\S+)",
    re.IGNORECASE,
)
_ARP_IFACE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+---")
# Nur dynamische Einträge sind echte Nachbarn. "statisch" = Broadcast/
# Multicast, "ungültig"/"invalid" = gesweepte Adresse ohne Antwort (MAC 00-…)
_DYNAMIC_PREFIX = "dyn"


def _default_route_ip() -> str | None:
    """Lokale IPv4 der Schnittstelle mit Standardroute (sendet nichts)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            # connect() auf UDP legt nur die Route fest, es geht kein Paket raus
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, nie real erreichbar
            return s.getsockname()[0]
    except OSError:
        return None


def _interface_for_ip(ip: str) -> Tuple[str | None, str | None]:
    """(Schnittstellenname, Netzmaske) zu einer lokalen IPv4."""
    try:
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == ip:
                    return name, a.netmask
    except Exception:
        pass
    return None, None


def is_private_network(net: ipaddress._BaseNetwork) -> bool:
    return (net.is_private or net.is_link_local) and not net.is_loopback


def resolve_target(cidr: str | None) -> Dict[str, Any]:
    """
    Bestimmt das Zielnetz. Rückgabe: {network, interface, local_ip, error}.
    Ohne CIDR: Netz der Standardroute.
    """
    if cidr:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError as e:
            return {"network": None, "interface": None, "local_ip": None,
                    "error": f"Ungültiges Netz '{cidr}': {e}"}
        return {"network": net, "interface": None, "local_ip": None, "error": None}

    local_ip = _default_route_ip()
    if not local_ip:
        return {"network": None, "interface": None, "local_ip": None,
                "error": "Keine Netzwerkschnittstelle mit Standardroute gefunden."}
    iface, mask = _interface_for_ip(local_ip)
    if not mask:
        return {"network": None, "interface": iface, "local_ip": local_ip,
                "error": f"Netzmaske für {local_ip} nicht ermittelbar – Netz bitte per CIDR angeben."}
    net = ipaddress.ip_network(f"{local_ip}/{mask}", strict=False)
    return {"network": net, "interface": iface, "local_ip": local_ip, "error": None}


def _ping_command(ip: str, timeout_ms: int) -> List[str]:
    # IP wird vorher validiert; Liste statt String -> keine Shell-Interpretation
    ipaddress.ip_address(ip)
    if platform.system() == "Windows":
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]


def ping_host(ip: str, timeout_ms: int = DEFAULT_PING_TIMEOUT_MS) -> Dict[str, Any]:
    """Ein Ping. alive nur bei echter Echo-Antwort (TTL in der Ausgabe)."""
    try:
        proc = subprocess.run(
            _ping_command(ip, timeout_ms),
            capture_output=True,
            # Konsolenausgabe ist OEM-kodiert (cp850); nur ASCII "TTL=" zählt
            encoding="ascii",
            errors="replace",
            timeout=timeout_ms / 1000 + 5,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ip": ip, "alive": False, "ttl": None, "error": type(e).__name__}
    out = proc.stdout or ""
    m = _TTL.search(out)
    alive = proc.returncode == 0 and m is not None
    ttl = int(re.sub(r"\D", "", m.group(0))) if (alive and m) else None
    return {"ip": ip, "alive": alive, "ttl": ttl, "error": None}


def parse_arp_table(text: str) -> List[Dict[str, Any]]:
    """Parst `arp -a` (Windows-Format, sprachunabhängig über Muster)."""
    entries: List[Dict[str, Any]] = []
    iface = None
    for line in (text or "").splitlines():
        m_if = _ARP_IFACE.search(line)
        if m_if:
            iface = m_if.group(1)
            continue
        m = _ARP_LINE.match(line)
        if not m:
            continue
        ip, mac, kind = m.groups()
        mac = mac.lower().replace(":", "-")
        entries.append({
            "ip": ip,
            "mac": mac,
            "dynamic": kind.lower().startswith(_DYNAMIC_PREFIX),
            "interface": iface,
        })
    return entries


def _read_arp_table() -> Tuple[List[Dict[str, Any]], str | None]:
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, encoding="ascii",
                              errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], f"arp -a fehlgeschlagen: {type(e).__name__}"
    return parse_arp_table(proc.stdout or ""), None


def _is_unicast_neighbor(ip: ipaddress.IPv4Address, mac: str, net) -> bool:
    if ip not in net or ip == net.network_address or ip == net.broadcast_address:
        return False
    # Broadcast-/Multicast-MACs (ff-ff-…, 01-00-5e-…) sind keine Geräte
    first_octet = int(mac[:2], 16)
    return mac not in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00") and not first_octet & 1


def _result(**fields: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "network": None, "interface": None, "local_ip": None,
        "hosts_scanned": 0, "hosts": [],
        "summary": {"alive": 0, "icmp": 0, "arp_only": 0},
        "aborted": False, "refused": False, "errors": [],
    }
    base.update(fields)
    return base


def discover_hosts(
    cidr: str | None = None,
    *,
    timeout_ms: int = DEFAULT_PING_TIMEOUT_MS,
    max_workers: int = MAX_WORKERS,
    use_arp: bool = True,
) -> Dict[str, Any]:
    """
    Ping-Sweep + ARP-Ergänzung im (privaten) Zielnetz.

    hosts: [{ip, alive_via: "icmp"|"arp", ttl, mac, hostname: None}]
    """
    target = resolve_target(cidr)
    if target["error"]:
        return _result(interface=target["interface"], local_ip=target["local_ip"],
                       errors=[target["error"]])

    net = target["network"]
    common = {"network": str(net), "interface": target["interface"], "local_ip": target["local_ip"]}

    if net.version != 4:
        return _result(**common, refused=True,
                       errors=["Nur IPv4-Netze werden unterstützt (IPv6-Netze sind zu groß für einen Sweep)."])
    if not is_private_network(net):
        return _result(**common, refused=True,
                       errors=["Kein privates Netz – Discovery nur im eigenen LAN (RFC 1918/Link-Local)."])
    if net.num_addresses > MAX_HOSTS + 2:
        return _result(**common, refused=True,
                       errors=[f"Netz zu groß ({net.num_addresses} Adressen, max. {MAX_HOSTS}) – "
                               "bitte ein kleineres Netz per CIDR angeben, z. B. /24."])

    hosts = [str(h) for h in net.hosts()]
    if net.prefixlen >= 31:  # /31, /32: hosts() liefert alles
        hosts = [str(h) for h in net]
    timeout_ms = int(min(max(timeout_ms, 100), 5000))
    workers = int(min(max(max_workers, 1), MAX_WORKERS, len(hosts)))

    found: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    aborted = False

    executor = ThreadPoolExecutor(max_workers=workers)
    pending: set[Future] = {executor.submit(ping_host, ip, timeout_ms) for ip in hosts}
    try:
        while pending:
            done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            for f in done:
                r = f.result()
                if r["alive"]:
                    found[r["ip"]] = {"ip": r["ip"], "alive_via": "icmp", "ttl": r["ttl"], "mac": None}
    except KeyboardInterrupt:
        aborted = True
    finally:
        executor.shutdown(wait=not aborted, cancel_futures=True)

    if use_arp and not aborted:
        # Nach dem Sweep stehen auch ICMP-stumme Geräte in der ARP-Tabelle
        arp_entries, arp_err = _read_arp_table()
        if arp_err:
            errors.append(arp_err)
        for e in arp_entries:
            try:
                ip = ipaddress.ip_address(e["ip"])
            except ValueError:
                continue
            if not e["dynamic"] or not _is_unicast_neighbor(ip, e["mac"], net):
                continue
            entry = found.setdefault(e["ip"], {"ip": e["ip"], "alive_via": "arp", "ttl": None, "mac": None})
            entry["mac"] = e["mac"]

    # eigene Adresse markieren statt verschweigen
    for entry in found.values():
        entry["is_self"] = entry["ip"] == target["local_ip"]

    ordered = sorted(found.values(), key=lambda h: ipaddress.ip_address(h["ip"]))
    icmp = sum(1 for h in ordered if h["alive_via"] == "icmp")
    return _result(
        **common,
        hosts_scanned=len(hosts),
        hosts=ordered,
        summary={"alive": len(ordered), "icmp": icmp, "arp_only": len(ordered) - icmp},
        aborted=aborted,
        errors=errors,
    )
