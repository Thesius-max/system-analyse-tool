"""
ioc – Abgleich eines System-Snapshots gegen eine IOC-Liste.

IOC = Indicator of Compromise. Diese Schicht (analog zu diff.py, kein Collector)
nimmt einen `collect_system_info()`-Snapshot und eine geladene IOC-Liste und
meldet Treffer in den zuverlässig matchbaren Datenpunkten:

- SHA256/MD5 von Executables (laufende Prozesse + geplante Aufgaben) gegen
  Hash-IOCs (Dateien werden nur gehasht, wenn überhaupt Hash-IOCs vorliegen)
- Dateiname (Basename) gegen Dateinamen-IOCs
- Remote-IP offener Verbindungen gegen IP-IOCs (C2)

Bewusst nicht im Scope (v1): Service-`binpath` und Registry-`command` sind roh
inkl. Argumenten/Quotes und lassen sich nicht verlässlich in einen Dateipfad
zerlegen – sie werden nicht gehasht. Geplante Aufgaben dagegen haben in unserem
persistence-Collector ein sauberes `execute`-Feld (Argumente separat).
"""

import hashlib
import ipaddress
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")

# Reihenfolge = Anzeige-/Iterationsreihenfolge der IOC-Typen
IOC_TYPES = ("sha256", "md5", "ip", "filename")


def _classify(token: str) -> Tuple[str, str]:
    """Ordnet einen IOC-Token einem Typ zu und liefert (typ, normalisierter_wert)."""
    if _HEX64.match(token):
        return "sha256", token.lower()
    if _HEX32.match(token):
        return "md5", token.lower()
    try:
        return "ip", str(ipaddress.ip_address(token))
    except ValueError:
        pass
    return "filename", token.lower()


def load_iocs(path: str) -> Dict[str, set]:
    """
    Lädt IOCs aus einer Textdatei (eine Zeile pro Indikator, '#' = Kommentar).

    Auto-Klassifizierung: 64 Hex -> SHA256, 32 Hex -> MD5, IPv4/IPv6 -> IP,
    sonst -> Dateiname (Basename, case-insensitiv).
    """
    iocs: Dict[str, set] = {t: set() for t in IOC_TYPES}

    # utf-8-sig: ein BOM (Notepad/PowerShell) würde sonst still den ersten
    # IOC verfälschen. Wirft OSError bzw. UnicodeDecodeError (ValueError).
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            token = line.split("#", 1)[0].strip()
            if not token:
                continue
            kind, value = _classify(token)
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


def _norm_ip(value: Optional[str]) -> Optional[str]:
    """Normalisiert eine IP-Adresse (v4/v6) oder gibt None bei ungültig zurück."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _hash_candidates(snapshot: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """
    Sammelt (where, path, context) für saubere Executable-Pfade aus dem Snapshot.

    Nur Pfade, die wirklich ein Dateipfad sind: Prozess-`exe` und Task-`execute`.
    """
    candidates: List[Tuple[str, str, Dict[str, Any]]] = []

    for p in snapshot.get("processes", {}).get("all", []):
        exe = p.get("exe")
        if exe:
            candidates.append(("process", exe, {"pid": p.get("pid"), "name": p.get("name"), "exe": exe}))

    for t in snapshot.get("persistence", {}).get("scheduled_tasks", []):
        execute = t.get("execute")
        if execute:
            candidates.append(("scheduled_task", execute, {"name": t.get("name"), "path": t.get("path"), "execute": execute}))

    return candidates


def match_iocs(snapshot: Dict[str, Any], iocs: Dict[str, set]) -> Dict[str, Any]:
    """
    Gleicht einen Snapshot gegen IOCs ab.

    Rückgabeformat:
    {
        "enabled": True,
        "ioc_counts": {"sha256": int, "md5": int, "ip": int, "filename": int},
        "matches": [ {type, ioc, where, detail}, ... ],
        "summary": {"total_matches": int, "files_hashed": int, "hash_errors": int},
        "errors": [ {path, error, msg}, ... ],
    }
    """
    matches: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    files_hashed = 0
    hash_errors = 0

    hash_algos = [a for a in ("sha256", "md5") if iocs.get(a)]
    candidates = _hash_candidates(snapshot)

    # --- Dateiname-Treffer (kein Hashing nötig) ---
    if iocs.get("filename"):
        for where, path, ctx in candidates:
            base = os.path.basename(path).lower()
            if base in iocs["filename"]:
                matches.append({"type": "filename", "ioc": base, "where": where, "detail": ctx})

    # --- Hash-Treffer (nur wenn Hash-IOCs vorliegen) ---
    if hash_algos:
        path_hashes: Dict[str, Optional[Dict[str, str]]] = {}
        for _where, path, _ctx in candidates:
            if path in path_hashes:
                continue
            if os.path.isfile(path):
                try:
                    path_hashes[path] = _hash_file(path, hash_algos)
                    files_hashed += 1
                except OSError as e:
                    path_hashes[path] = None
                    hash_errors += 1
                    errors.append({"path": path, "error": type(e).__name__, "msg": str(e)})
            else:
                path_hashes[path] = None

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
        for c in snapshot.get("network_connections", {}).get("all", []):
            norm = _norm_ip(c.get("remote_address"))
            if norm and norm in iocs["ip"]:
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
        "matches": matches,
        "summary": {
            "total_matches": len(matches),
            "files_hashed": files_hashed,
            "hash_errors": hash_errors,
        },
        "errors": errors,
    }
