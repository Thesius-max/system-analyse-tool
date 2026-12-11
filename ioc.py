"""
ioc – Abgleich eines System-Snapshots gegen eine IOC-Liste.

IOC = Indicator of Compromise. Diese Schicht (analog zu diff.py, kein Collector)
nimmt einen `collect_system_info()`-Snapshot und eine geladene IOC-Liste und
meldet Treffer in den zuverlässig matchbaren Datenpunkten:

- SHA256/MD5 von Executables (laufende Prozesse + alle Exec-Aktionen geplanter
  Aufgaben) gegen Hash-IOCs (Dateien werden nur gehasht, wenn überhaupt
  Hash-IOCs vorliegen)
- Dateiname (Basename) gegen Dateinamen-IOCs; Prozesse ohne lesbaren Pfad
  über ihren Namen
- Remote-IP offener Verbindungen gegen IP-IOCs (C2)

Pfade: Prozess-`exe` ist ein sauberer Pfad. Task-`execute` dagegen nicht
(%windir%, Anführungszeichen) – gehasht wird deshalb `execute_resolved` aus
dem Collector. Gehasht werden nur lokale, absolute Pfade:
- UNC-/Netzwerkpfade (\\\\host\\share) werden nie angefasst – schon
  `os.path.isfile` würde eine SMB-Verbindung aufbauen (als Admin: NTLM-Leak,
  und das Tool soll netzfrei bleiben).
- Pfade mit unaufgelöstem %VAR% und relative Pfade (Ergebnis hinge vom
  Arbeitsverzeichnis ab) werden übersprungen.
Alle Übersprünge werden in `summary` gezählt, damit "0 Treffer" nicht still
"nichts geprüft" bedeutet.

Bewusst nicht im Scope: Service-`binpath` und Registry-`command` sind roh
inkl. Argumenten/Quotes und lassen sich nicht verlässlich in einen Dateipfad
zerlegen – sie werden nicht gehasht.
"""

import hashlib
import ipaddress
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_IP_PORT = re.compile(r"^\[?[0-9a-fA-F:.]+\]?:\d+$")
_ENV_VAR = re.compile(r"%[^%\\/]+%")
_DRIVE_ABS = re.compile(r"^[A-Za-z]:[\\/]")

# Zeichen, die in einem reinen Dateinamen-IOC nicht vorkommen sollten:
# Pfadtrenner, Laufwerks-/Port-Doppelpunkt, CSV-/Listen-Trenner
_NOT_IN_FILENAME = ("\\", "/", ":", ",", ";", "\t")

# Reihenfolge = Anzeige-/Iterationsreihenfolge der IOC-Typen
IOC_TYPES = ("sha256", "md5", "ip", "filename")


def _norm_ip(value: Optional[str]) -> Optional[str]:
    """
    Normalisiert eine IP-Adresse oder liefert None bei ungültig.

    Gleiche Normalisierung für IOC-Liste und Verbindungen: IPv6-Scope-ID
    (fe80::1%12) wird entfernt, IPv4-mapped (::ffff:1.2.3.4) zu IPv4.
    """
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(str(value).strip().split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def _reject_reason(token: str) -> Optional[str]:
    """Grund, warum ein Token kein verwertbarer IOC ist; None, wenn ok."""
    if _HEX40.match(token):
        return "SHA1 wird nicht unterstützt (nur SHA256/MD5)"
    if _IP_PORT.match(token) and _norm_ip(token.rsplit(":", 1)[0].strip("[]")):
        return "IP mit Port – nur die IP angeben"
    if any(c in token for c in _NOT_IN_FILENAME):
        return "kein Hash/IP/Dateiname erkennbar (Pfad oder Trennzeichen) – nur den Dateinamen angeben"
    return None


def _classify(token: str) -> Tuple[str, str]:
    """Ordnet einen IOC-Token einem Typ zu und liefert (typ, normalisierter_wert)."""
    if _HEX64.match(token):
        return "sha256", token.lower()
    if _HEX32.match(token):
        return "md5", token.lower()
    ip = _norm_ip(token)
    if ip:
        return "ip", ip
    if _reject_reason(token):
        return "unrecognized", token
    return "filename", token.lower()


def load_iocs(path: str) -> Dict[str, Any]:
    """
    Lädt IOCs aus einer Textdatei (eine Zeile pro Indikator, '#' = Kommentar).

    Auto-Klassifizierung: 64 Hex -> SHA256, 32 Hex -> MD5, IPv4/IPv6 -> IP,
    ein schlichter Dateiname -> Dateiname (Basename, case-insensitiv).
    Alles andere (SHA1, Pfade, IP:Port, CSV-Zeilen) landet mit Zeilennummer
    und Grund in `unrecognized`, statt still als Dateiname nie zu matchen.
    """
    iocs: Dict[str, Any] = {t: set() for t in IOC_TYPES}
    iocs["unrecognized"] = []

    # utf-8-sig: ein BOM (Notepad/PowerShell) würde sonst still den ersten
    # IOC verfälschen. Wirft OSError bzw. UnicodeDecodeError (ValueError).
    with open(path, "r", encoding="utf-8-sig") as f:
        for lineno, line in enumerate(f, start=1):
            token = line.split("#", 1)[0].strip()
            if not token:
                continue
            kind, value = _classify(token)
            if kind == "unrecognized":
                iocs["unrecognized"].append({"line": lineno, "token": token, "reason": _reject_reason(token)})
            else:
                iocs[kind].add(value)

    return iocs


def _hash_file(path: str, algos: List[str]) -> Dict[str, str]:
    """Berechnet die angeforderten Hashes einer Datei (chunked)."""
    hashers = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            for h in hashers.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in hashers.items()}


def _path_status(path: str) -> str:
    """
    "ok" (lokal, absolut) | "remote" (UNC) | "unresolved" (%VAR% übrig) | "relative".

    Reine String-Prüfung – darf keinerlei Dateisystemzugriff auslösen.
    """
    p = path.strip()
    if p[:4] in ("\\\\?\\", "\\\\.\\", "//?/", "//./"):
        rest = p[4:]
        if rest[:4].upper() in ("UNC\\", "UNC/"):
            return "remote"
        p = rest
    elif p.startswith(("\\\\", "//")):
        return "remote"
    if _ENV_VAR.search(p):
        return "unresolved"
    if os.name == "nt":
        return "ok" if _DRIVE_ABS.match(p) else "relative"
    return "ok" if os.path.isabs(p) else "relative"


def _basename(path: str) -> str:
    # Windows- und POSIX-Trenner, unabhängig von der Plattform des Laufs
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()


def _resolve_task_path(action: Dict[str, Any]) -> Optional[str]:
    resolved = action.get("execute_resolved")
    if resolved:
        return resolved
    execute = action.get("execute")
    return os.path.expandvars(execute.strip().strip('"')) if execute else None


def _task_actions(t: Dict[str, Any]) -> List[Dict[str, Any]]:
    actions = t.get("actions")
    if isinstance(actions, list):
        return [a for a in actions if isinstance(a, dict) and a.get("execute")]
    # ältere Snapshots: nur die erste Exec-Aktion
    return [{"execute": t.get("execute"), "execute_resolved": t.get("execute_resolved")}] if t.get("execute") else []


def _hash_candidates(snapshot: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """
    Sammelt (where, path, context) für Executable-Pfade aus dem Snapshot:
    Prozess-`exe` und die aufgelösten Pfade aller Exec-Aktionen geplanter Aufgaben.
    """
    candidates: List[Tuple[str, str, Dict[str, Any]]] = []

    for p in (snapshot.get("processes") or {}).get("all", []):
        exe = p.get("exe")
        if exe:
            candidates.append(("process", exe, {"pid": p.get("pid"), "name": p.get("name"), "exe": exe}))

    for t in (snapshot.get("persistence") or {}).get("scheduled_tasks", []):
        for a in _task_actions(t):
            path = _resolve_task_path(a)
            if path:
                candidates.append(("scheduled_task", path, {
                    "name": t.get("name"), "path": t.get("path"),
                    "execute": a.get("execute"), "execute_resolved": path,
                }))

    return candidates


def match_iocs(snapshot: Dict[str, Any], iocs: Dict[str, Any]) -> Dict[str, Any]:
    """
    Gleicht einen Snapshot gegen IOCs ab.

    Rückgabeformat:
    {
        "enabled": True,
        "ioc_counts": {"sha256": int, "md5": int, "ip": int, "filename": int},
        "unrecognized": [ {line, token, reason}, ... ],   # aus load_iocs
        "matches": [ {type, ioc, where, detail}, ... ],
        "summary": {"total_matches": int, "files_hashed": int, "hash_errors": int,
                    "skipped_remote": int, "skipped_unresolved": int,
                    "skipped_relative": int, "skipped_not_found": int},
        "errors": [ {path, error, msg}, ... ],
    }
    """
    matches: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    skipped = {"remote": 0, "unresolved": 0, "relative": 0, "not_found": 0}
    files_hashed = 0
    hash_errors = 0

    hash_algos = [a for a in ("sha256", "md5") if iocs.get(a)]
    candidates = _hash_candidates(snapshot)

    # --- Dateiname-Treffer (kein Hashing, kein Dateizugriff) ---
    if iocs.get("filename"):
        for where, path, ctx in candidates:
            base = _basename(path)
            if base in iocs["filename"]:
                matches.append({"type": "filename", "ioc": base, "where": where, "detail": ctx})
        # Prozesse ohne lesbaren Pfad (AccessDenied ohne Admin) über den Namen –
        # nur bei exe=None, damit nichts doppelt matcht
        for p in (snapshot.get("processes") or {}).get("all", []):
            name = p.get("name")
            if not p.get("exe") and name and name.lower() in iocs["filename"]:
                matches.append({"type": "filename", "ioc": name.lower(), "where": "process",
                                "detail": {"pid": p.get("pid"), "name": name, "exe": None}})

    # --- Hash-Treffer (nur wenn Hash-IOCs vorliegen) ---
    if hash_algos:
        path_hashes: Dict[str, Optional[Dict[str, str]]] = {}
        for _where, path, _ctx in candidates:
            if path in path_hashes:
                continue
            path_hashes[path] = None
            status = _path_status(path)
            if status != "ok":
                skipped[status] += 1
                continue
            if not os.path.isfile(path):
                skipped["not_found"] += 1
                continue
            try:
                path_hashes[path] = _hash_file(path, hash_algos)
                files_hashed += 1
            except OSError as e:
                hash_errors += 1
                errors.append({"path": path, "error": type(e).__name__, "msg": str(e)})

        for where, path, ctx in candidates:
            digests = path_hashes.get(path)
            if not digests:
                continue
            for algo in hash_algos:
                digest = digests.get(algo)
                if digest and digest in iocs[algo]:
                    matches.append({"type": algo, "ioc": digest, "where": where, "detail": {**ctx, "hash": digest}})

    # --- IP-Treffer (C2) ---
    if iocs.get("ip"):
        ioc_ips = {_norm_ip(ip) or ip for ip in iocs["ip"]}
        for c in (snapshot.get("network_connections") or {}).get("all", []):
            norm = _norm_ip(c.get("remote_address"))
            if norm and norm in ioc_ips:
                matches.append(
                    {
                        "type": "ip",
                        "ioc": norm,
                        "where": "connection",
                        "detail": {
                            "pid": c.get("pid"),
                            "process": c.get("process"),
                            "remote": f"{c.get('remote_address')}:{c.get('remote_port')}",
                            "proto": c.get("proto"),
                        },
                    }
                )

    return {
        "enabled": True,
        "ioc_counts": {t: len(iocs.get(t, ())) for t in IOC_TYPES},
        "unrecognized": list(iocs.get("unrecognized", [])),
        "matches": matches,
        "summary": {
            "total_matches": len(matches),
            "files_hashed": files_hashed,
            "hash_errors": hash_errors,
            "skipped_remote": skipped["remote"],
            "skipped_unresolved": skipped["unresolved"],
            "skipped_relative": skipped["relative"],
            "skipped_not_found": skipped["not_found"],
        },
        "errors": errors,
    }
