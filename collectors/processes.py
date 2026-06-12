"""
Prozess-Triage.

Listet laufende Prozesse und kategorisiert sie:
- `suspicious`: exe-Pfad liegt in temp/tmp/downloads
- `unknown`:    exe-Pfad nicht lesbar (typisch AccessDenied bei System-Prozessen)

Wichtig: `exe is None` darf NICHT als verdächtig gelten – sonst landen unter
Windows Dutzende normale System-Prozesse in der Verdachtsliste (False Positives).
"""

import platform
from pathlib import Path
from typing import Any, Dict, List

import psutil


def _is_path_suspicious(exe: str) -> bool:
    """Prüft, ob der Pfad aus einem typischen Malware-Ablageort stammt."""
    exe_str = Path(exe).as_posix().lower()

    suspicious_keywords = [
        "/temp/",
        "/tmp/",
        "/downloads/",
    ]

    return any(kw in exe_str for kw in suspicious_keywords)


def analyze_processes() -> Dict[str, Any]:
    processes: List[Dict[str, Any]] = []
    suspicious: List[Dict[str, Any]] = []
    unknown: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []

    is_windows = platform.system() == "Windows"

    for proc in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        try:
            info = proc.info

            entry: Dict[str, Any] = {
                "pid": info.get("pid"),
                "name": info.get("name"),
                "exe": info.get("exe"),
                "username": info.get("username"),
                "cmdline": info.get("cmdline"),
            }

            processes.append(entry)

            is_core_system = is_windows and entry["pid"] in (0, 4)

            if not is_core_system:
                # Kein Pfad lesbar (typisch: AccessDenied bei System-Prozessen)
                # -> "unbekannt", nicht "verdächtig", sonst viele False Positives
                if entry["exe"] is None:
                    unknown.append(entry)
                elif _is_path_suspicious(entry["exe"]):
                    suspicious.append(entry)

        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            errors.append(
                {
                    "pid": getattr(proc, "pid", None),
                    "error": type(e).__name__,
                    "msg": str(e),
                }
            )

    return {
        "all": processes,
        "suspicious": suspicious,
        "unknown": unknown,
        "summary": {
            "total_processes": len(processes),
            "suspicious_count": len(suspicious),
            "unknown_count": len(unknown),
            "errors": len(errors),
        },
        "errors": errors,
    }
