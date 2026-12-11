"""
Prozess-Triage.

Listet laufende Prozesse und kategorisiert sie:
- `suspicious`: exe-Pfad (oder bei Skript-Hosts ein Argument) liegt in
  temp/tmp/downloads; Stufe/Grund in `suspicion_level`/`suspicious_reason`
  (gemeinsame Heuristik: collectors/_heuristics.py)
- `unknown`:    exe-Pfad nicht lesbar (typisch AccessDenied bei System-Prozessen)

Wichtig: `exe is None` darf NICHT als verdächtig gelten – sonst landen unter
Windows Dutzende normale System-Prozesse in der Verdachtsliste (False Positives).
"""

import platform
from typing import Any, Dict, List

import psutil

from ._heuristics import HIGH, LOW, annotate, assess, assess_command


def _is_path_suspicious(exe: str) -> bool:
    """Prüft, ob der Pfad aus einem typischen Malware-Ablageort stammt (Stufe high)."""
    return assess(exe)[0] == HIGH


def _assess_process(exe: str, cmdline: List[str] | None) -> tuple[str | None, str | None]:
    """
    Bewertet exe-Pfad und Argumente (cmdline ohne argv[0]).

    Ein verdächtiger Pfad nur in den Argumenten zählt voll bei Skript-Hosts
    (powershell -File ...\\Downloads\\a.ps1), sonst nur "low".
    """
    args = " ".join(str(a) for a in (cmdline or [])[1:]) or None
    return assess_command(exe, args)


def analyze_processes() -> Dict[str, Any]:
    processes: List[Dict[str, Any]] = []
    suspicious: List[Dict[str, Any]] = []
    unknown: List[Dict[str, Any]] = []
    # Bleibt leer: process_iter(attrs) fängt AccessDenied/ZombieProcess je
    # Attribut selbst ab (Wert None) und überspringt beendete Prozesse. Ein
    # nicht lesbarer Pfad landet daher als exe=None in `unknown`. Schlüssel
    # bleibt für die Snapshot-Form erhalten.
    errors: List[Dict[str, Any]] = []

    is_windows = platform.system() == "Windows"

    for proc in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        info = proc.info

        entry: Dict[str, Any] = {
            "pid": info.get("pid"),
            "name": info.get("name"),
            "exe": info.get("exe"),
            "username": info.get("username"),
            "cmdline": info.get("cmdline"),
        }
        processes.append(entry)

        if is_windows and entry["pid"] in (0, 4):
            annotate(entry, (None, None))
            continue

        # Kein Pfad lesbar (typisch: AccessDenied bei System-Prozessen)
        # -> "unbekannt", nicht "verdächtig", sonst viele False Positives
        if entry["exe"] is None:
            annotate(entry, (None, None))
            unknown.append(entry)
            continue

        annotate(entry, _assess_process(entry["exe"], entry["cmdline"]))
        if entry["suspicious"]:
            suspicious.append(entry)

    return {
        "all": processes,
        "suspicious": suspicious,
        "unknown": unknown,
        "summary": {
            "total_processes": len(processes),
            "suspicious_count": len(suspicious),
            "unknown_count": len(unknown),
            "low_suspicion_count": sum(1 for p in processes if p.get("suspicion_level") == LOW),
            "errors": len(errors),
        },
        "errors": errors,
    }
