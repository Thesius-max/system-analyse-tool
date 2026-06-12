# process_analysis.py

import platform
from pathlib import Path
from typing import Any, Dict, List

import psutil


def _is_path_suspicious(exe: str | None) -> bool:

    if not exe:

        return True

    exe_path = Path(exe)

    exe_str = exe_path.as_posix().lower()

    suspicious_keywords = [
        "/temp/",
        "\\temp\\",
        "/tmp/",
        "\\tmp\\",
        "/downloads/",
        "\\downloads\\",
    ]

    return any(kw in exe_str for kw in suspicious_keywords)


def _is_name_suspicious(name: str | None) -> bool:

    if not name:
        return True
    
    return False


def analyze_processes() -> Dict[str, Any]:

    processes: List[Dict[str, Any]] = []
    suspicious: List[Dict[str, Any]] = []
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
                if _is_path_suspicious(entry["exe"]) or _is_name_suspicious(
                    entry["name"]
            ):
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
        "summary": {
            "total_processes": len(processes),
            "suspicious_count": len(suspicious),
            "errors": len(errors),
        },
        "errors": errors,
    }
