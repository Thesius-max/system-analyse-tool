"""
Persistenz-Enumeration (Windows-Autostart).

IR-relevant: hier verstecken sich die meisten echten Funde, die eine reine
Pfad-Heuristik auf laufenden Prozessen nicht sieht. Enumeriert die klassischen
Autostart-Mechanismen:

- Registry-Run-Keys (HKLM/HKCU, inkl. WOW6432Node)
- Autostart-Ordner (Benutzer + alle Benutzer)
- Geplante Aufgaben (Scheduled Tasks)
- Dienste mit automatischem Start

Jeder Teil-Sammler degradiert still: Fehler (fehlende Rechte, nicht vorhandene
Schlüssel) landen in `errors`, statt das ganze Modul abzubrechen. Auf
Nicht-Windows-Systemen wird `supported=False` zurückgegeben.
"""

import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import psutil

try:
    import winreg
except ImportError:  # Nicht-Windows
    winreg = None


# Ablageorte, aus denen Autostart-Einträge typischerweise nicht stammen sollten.
# %temp%/%tmp% erfassen den häufigen Fall, dass die Umgebungsvariable selbst der
# Temp-Ordner ist (z. B. "%TEMP%\\x.exe" in einem Run-Key) – dort fehlt der Slash
# um "temp", den die \temp\-/temp/-Marker bräuchten.
_SUSPICIOUS_KEYWORDS = (
    "\\temp\\", "/temp/", "%temp%",
    "\\tmp\\", "/tmp/", "%tmp%",
    "\\downloads\\", "/downloads/",
)


def _looks_suspicious(text: str | None) -> bool:
    """Grobe Heuristik: verweist der Befehl/Pfad auf temp/tmp/downloads?"""
    if not text:
        return False
    low = text.lower()
    return any(kw in low for kw in _SUSPICIOUS_KEYWORDS)


def _collect_registry_run(errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Liest die Run/RunOnce-Schlüssel aus HKLM und HKCU."""
    if winreg is None:
        return []

    run_keys = [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]

    entries: List[Dict[str, Any]] = []

    for hive, hive_name, subkey in run_keys:
        try:
            key = winreg.OpenKey(hive, subkey)
        except FileNotFoundError:
            # Schlüssel existiert auf diesem System nicht -> kein Fehler
            continue
        except OSError as e:
            errors.append({"source": f"registry:{hive_name}\\{subkey}", "error": type(e).__name__, "msg": str(e)})
            continue

        try:
            value_count = winreg.QueryInfoKey(key)[1]
            for i in range(value_count):
                try:
                    name, value, _type = winreg.EnumValue(key, i)
                except OSError:
                    break
                command = value if isinstance(value, str) else str(value)
                entries.append(
                    {
                        "hive": hive_name,
                        "key_path": subkey,
                        "name": name,
                        "command": command,
                        "suspicious": _looks_suspicious(command),
                    }
                )
        finally:
            winreg.CloseKey(key)

    return entries


def _collect_startup_folders(errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Listet Einträge der Autostart-Ordner (Benutzer + alle Benutzer)."""
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("ProgramData")

    folders = []
    if appdata:
        folders.append(("user", Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if programdata:
        folders.append(("all_users", Path(programdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"))

    entries: List[Dict[str, Any]] = []

    for scope, folder in folders:
        if not folder.is_dir():
            continue
        try:
            for item in folder.iterdir():
                if item.name.lower() == "desktop.ini":
                    continue
                path_str = str(item)
                entries.append(
                    {
                        "scope": scope,
                        "folder": str(folder),
                        "entry": item.name,
                        "path": path_str,
                        "suspicious": _looks_suspicious(path_str),
                    }
                )
        except OSError as e:
            errors.append({"source": f"startup:{folder}", "error": type(e).__name__, "msg": str(e)})

    return entries


def _collect_scheduled_tasks(errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Liest geplante Aufgaben via PowerShell (Get-ScheduledTask) als JSON."""
    ps_command = (
        # UTF-8 ohne BOM erzwingen: Konsolen-Codepage (cp850) != Python-Default
        # (cp1252) -> sonst Dekodierfehler bei Umlauten in Task-Namen.
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        "$ErrorActionPreference='SilentlyContinue'; "
        "Get-ScheduledTask | ForEach-Object { "
        "$a = $_.Actions | Where-Object { $_.Execute } | Select-Object -First 1; "
        "[PSCustomObject]@{ "
        "Name=$_.TaskName; Path=$_.TaskPath; State=[string]$_.State; "
        "Author=$_.Author; Execute=$a.Execute; Arguments=$a.Arguments } "
        "} | ConvertTo-Json -Compress"
    )

    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            timeout=30,
        )
    except Exception as e:
        errors.append({"source": "scheduled_tasks", "error": type(e).__name__, "msg": str(e)})
        return []

    output = (completed.stdout or "").strip().lstrip("\ufeff")
    if not output:
        return []

    try:
        data = json.loads(output)
    except json.JSONDecodeError as e:
        errors.append({"source": "scheduled_tasks", "error": "JSONDecodeError", "msg": str(e)})
        return []

    tasks_raw = [data] if isinstance(data, dict) else data

    tasks: List[Dict[str, Any]] = []
    for t in tasks_raw:
        path = t.get("Path") or ""
        execute = t.get("Execute")
        tasks.append(
            {
                "name": t.get("Name"),
                "path": path,
                "state": t.get("State"),
                "author": t.get("Author"),
                "execute": execute,
                "arguments": t.get("Arguments"),
                # \Microsoft\... sind die mitgelieferten Windows-Aufgaben
                "is_microsoft": path.startswith("\\Microsoft\\"),
                "suspicious": _looks_suspicious(execute),
            }
        )

    return tasks


def _collect_autostart_services(errors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Listet Dienste mit automatischem Start (psutil.win_service_iter)."""
    if not hasattr(psutil, "win_service_iter"):
        return []

    services: List[Dict[str, Any]] = []

    try:
        service_iter = psutil.win_service_iter()
    except Exception as e:
        errors.append({"source": "services", "error": type(e).__name__, "msg": str(e)})
        return []

    for svc in service_iter:
        try:
            info = svc.as_dict()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception:
            continue

        start_type = info.get("start_type")
        if start_type != "automatic":
            continue

        binpath = info.get("binpath")
        services.append(
            {
                "name": info.get("name"),
                "display_name": info.get("display_name"),
                "start_type": start_type,
                "status": info.get("status"),
                "binpath": binpath,
                "username": info.get("username"),
                "suspicious": _looks_suspicious(binpath),
            }
        )

    return services


def get_persistence() -> Dict[str, Any]:
    """
    Sammelt Windows-Autostart-Persistenzmechanismen.

    Rückgabeformat:
    {
        "supported": bool,
        "registry_run":    [ {hive, key_path, name, command, suspicious}, ... ],
        "startup_folders": [ {scope, folder, entry, path, suspicious}, ... ],
        "scheduled_tasks": [ {name, path, state, author, execute, arguments,
                              is_microsoft, suspicious}, ... ],
        "services":        [ {name, display_name, start_type, status, binpath,
                              username, suspicious}, ... ],
        "summary":         { registry_run_count, startup_items_count,
                             scheduled_tasks_count, autostart_services_count,
                             suspicious_count },
        "errors":          [ {source, error, msg}, ... ],
    }
    """
    errors: List[Dict[str, Any]] = []

    if platform.system() != "Windows":
        return {
            "supported": False,
            "registry_run": [],
            "startup_folders": [],
            "scheduled_tasks": [],
            "services": [],
            "summary": {
                "registry_run_count": 0,
                "startup_items_count": 0,
                "scheduled_tasks_count": 0,
                "autostart_services_count": 0,
                "suspicious_count": 0,
            },
            "errors": [
                {"source": "persistence", "error": "Unsupported", "msg": "Nur unter Windows verfügbar."}
            ],
        }

    registry_run = _collect_registry_run(errors)
    startup_folders = _collect_startup_folders(errors)
    scheduled_tasks = _collect_scheduled_tasks(errors)
    services = _collect_autostart_services(errors)

    suspicious_count = sum(
        1
        for group in (registry_run, startup_folders, scheduled_tasks, services)
        for item in group
        if item.get("suspicious")
    )

    return {
        "supported": True,
        "registry_run": registry_run,
        "startup_folders": startup_folders,
        "scheduled_tasks": scheduled_tasks,
        "services": services,
        "summary": {
            "registry_run_count": len(registry_run),
            "startup_items_count": len(startup_folders),
            "scheduled_tasks_count": len(scheduled_tasks),
            "autostart_services_count": len(services),
            "suspicious_count": suspicious_count,
        },
        "errors": errors,
    }
