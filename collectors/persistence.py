"""
Persistenz-Enumeration (Windows-Autostart).

IR-relevant: hier verstecken sich die meisten echten Funde, die eine reine
Pfad-Heuristik auf laufenden Prozessen nicht sieht. Enumeriert:

- Registry-Autostart (HKLM + je geladenem Benutzer-Hive HKU\\<SID>):
  Run/RunOnce (inkl. WOW6432Node), Policies\\Explorer\\Run, Winlogon
  Shell/Userinit, IFEO-Debugger
- Autostart-Ordner aller Benutzerprofile + All Users, .lnk-Ziele aufgelöst
- Geplante Aufgaben mit allen Aktionen (Exec + ComHandler)
- Dienste mit automatischem Start
- Treiber mit Start boot/system/automatic

Warum HKU statt HKCU: `run.bat` startet elevated – ist das Admin-Konto ein
anderes als der angemeldete Benutzer, zeigt HKCU das falsche Profil. Nicht
geladene Hives (abgemeldete Benutzer) werden nicht eingehängt (bräuchte
RegLoadKey + Backup-Privileg).

Fehler degradieren still und landen in `errors` als
{source, error, msg, category, total}: `category` ist die betroffene Liste
(bzw. "all"), `total=True` heißt "Aufzählung ganz fehlgeschlagen" (Diff:
nicht vergleichbar), `total=False` "einzelne Quelle unlesbar" (Diff:
unvollständig). Auf Nicht-Windows-Systemen wird `supported=False` geliefert.

Hinweis zu `execute_resolved`: Umgebungsvariablen werden mit der Umgebung
des *sammelnden* Kontos expandiert – %APPDATA% o. Ä. kann bei Elevation mit
einem anderen Admin-Konto auf das falsche Profil zeigen.
"""

import json
import os
import platform
import re
import subprocess
from typing import Any, Dict, List, Tuple

import psutil

from ._heuristics import HIGH, LOW, annotate, assess, assess_command, combine

try:
    import winreg
except ImportError:  # Nicht-Windows
    winreg = None

Entry = Dict[str, Any]
Errors = List[Dict[str, Any]]

_PS_PREFIX = (
    # UTF-8 ohne BOM erzwingen: Konsolen-Codepage (cp850) != Python-Default
    # (cp1252) -> sonst Dekodierfehler bei Umlauten. Fortschrittsanzeigen
    # würden sonst als CLIXML auf stderr landen.
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
    "$ProgressPreference='SilentlyContinue'; "
)

_USER_SID = re.compile(r"^S-1-5-21-[\d-]+$")

_RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
_RUNONCE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
_POLICIES_RUN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
_WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
_STARTUP_REL = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"

# HKLM-Werte-Schlüssel: (Unterschlüssel, Art)
_MACHINE_RUN_KEYS = [
    (_RUN, "run"),
    (_RUNONCE, "run"),
    (_RUN.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\"), "run"),
    (_RUNONCE.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\"), "run"),
    (_POLICIES_RUN, "policies_run"),
]
_USER_RUN_KEYS = [(_RUN, "run"), (_RUNONCE, "run"), (_POLICIES_RUN, "policies_run")]

# Direkt im Autostart-Ordner abgelegte ausführbare Dateien/Skripte
# (legitime Installer legen dort .lnk-Verknüpfungen ab)
_EXEC_EXTS = frozenset({
    ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".dll", ".cpl", ".msi", ".jar",
})

_DRIVER_TYPES = {1: "kernel", 2: "filesystem"}
_DRIVER_STARTS = {0: "boot", 1: "system", 2: "automatic"}


def _looks_suspicious(text: str | None) -> bool:
    """Grobe Heuristik: verweist der Befehl/Pfad auf temp/tmp/downloads? (Stufe high)"""
    return assess(text)[0] == HIGH


def _err(errors: Errors, source: str, exc: Any, category: str, total: bool = False, msg: str | None = None) -> None:
    errors.append({
        "source": source,
        "error": exc if isinstance(exc, str) else type(exc).__name__,
        "msg": msg if msg is not None else str(exc),
        "category": category,
        "total": total,
    })


def _resolve_exec(execute: str | None) -> str | None:
    """Task-`execute` -> Dateipfad: Quotes/Leerraum weg, %VAR% expandiert."""
    if not execute:
        return None
    return os.path.expandvars(execute.strip().strip('"'))


def _run_powershell(script: str, timeout: int, env: Dict[str, str] | None = None) -> subprocess.CompletedProcess:
    # Kein check=True: nicht-terminierende Fehler können einen Exit-Code != 0
    # liefern, obwohl stdout vollständig ist. Bewertet wird stdout + stderr.
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_PREFIX + script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def _parse_ps_json(completed: subprocess.CompletedProcess) -> Any:
    """JSON aus stdout (BOM-tolerant); None bei leerer Ausgabe. Wirft ValueError."""
    output = (completed.stdout or "").strip().lstrip("\ufeff")
    return json.loads(output) if output else None


def _as_list(value: Any) -> List[Any]:
    # ConvertTo-Json liefert bei genau einem Element ein Objekt statt einer Liste
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _stderr_summary(stderr: str | None) -> str:
    lines = [l.strip() for l in (stderr or "").splitlines() if l.strip()]
    return " | ".join(lines[:3])[:500]


# --- Registry ----------------------------------------------------------------

def _open(hive: Any, subkey: str) -> Any:
    # KEY_WOW64_64KEY: ein 32-Bit-Python läse sonst die umgeleitete
    # WOW6432Node-Sicht statt der nativen Schlüssel
    return winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)


def _profiles(errors: Errors) -> List[Tuple[str, str | None, str | None]]:
    """(SID, Benutzername, Profilpfad) aller lokalen Benutzerprofile (S-1-5-21-*)."""
    out: List[Tuple[str, str | None, str | None]] = []
    try:
        root = _open(winreg.HKEY_LOCAL_MACHINE, _PROFILE_LIST)
    except OSError as e:
        _err(errors, "profiles", e, "all")
        return out
    with root:
        i = 0
        while True:
            try:
                sid = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            if not _USER_SID.match(sid):
                continue
            path = None
            try:
                with _open(root, sid) as k:
                    path = os.path.expandvars(winreg.QueryValueEx(k, "ProfileImagePath")[0])
            except OSError:
                pass
            user = os.path.basename(path.rstrip("\\")) if path else None
            out.append((sid, user, path))
    return out


def _loaded_user_sids(errors: Errors) -> List[str] | None:
    """SIDs geladener Benutzer-Hives unter HKU; None, wenn HKU nicht lesbar."""
    sids: List[str] = []
    try:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(winreg.HKEY_USERS, i)
            except OSError:
                break
            i += 1
            if _USER_SID.match(name):
                sids.append(name)
    except OSError as e:
        _err(errors, "registry:HKU", e, "registry_run")
        return None
    return sids


def _read_values(hive: Any, hive_name: str, subkey: str, key_path: str, kind: str,
                 user: str | None, sid: str | None, errors: Errors,
                 only: Tuple[str, ...] | None = None) -> List[Entry]:
    entries: List[Entry] = []
    try:
        key = _open(hive, subkey)
    except FileNotFoundError:
        return entries   # Schlüssel existiert hier nicht -> kein Fehler
    except OSError as e:
        _err(errors, f"registry:{hive_name}\\{key_path}", e, "registry_run")
        return entries

    with key:
        i = 0
        while True:
            try:
                name, value, _type = winreg.EnumValue(key, i)
            except OSError:
                break
            i += 1
            if only is not None and name not in only:
                continue
            command = value if isinstance(value, str) else str(value)
            entries.append({
                "hive": hive_name, "key_path": key_path, "name": name, "command": command,
                "kind": kind, "user": user, "sid": sid,
            })
    return entries


def _winlogon_default(name: str) -> str:
    windir = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    if name.lower() == "userinit":
        return os.path.join(windir, "system32", "userinit.exe").lower()
    return "explorer.exe"


def _assess_winlogon(entry: Entry) -> Tuple[str | None, str | None]:
    """Shell/Userinit existieren immer -> nur Abweichungen vom Standard melden."""
    value = os.path.expandvars(entry["command"] or "").strip().strip('"').lower()
    parts = [p.strip() for p in value.split(",") if p.strip()]   # Userinit endet mit ","
    default = _winlogon_default(entry["name"])
    if parts == [default] or (entry["name"].lower() == "shell" and parts == ["explorer.exe"]):
        return assess(entry["command"])
    return HIGH, f"Winlogon-{entry['name']} weicht vom Standard ab"


def _collect_ifeo(errors: Errors) -> List[Entry]:
    entries: List[Entry] = []
    for base in (_IFEO, _IFEO.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\")):
        try:
            root = _open(winreg.HKEY_LOCAL_MACHINE, base)
        except FileNotFoundError:
            continue
        except OSError as e:
            _err(errors, f"registry:HKLM\\{base}", e, "registry_run")
            continue
        with root:
            i = 0
            while True:
                try:
                    exe = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                entries += _read_values(winreg.HKEY_LOCAL_MACHINE, "HKLM", f"{base}\\{exe}",
                                        f"{base}\\{exe}", "ifeo", None, None, errors, only=("Debugger",))
    for e in entries:
        exe = e["key_path"].rsplit("\\", 1)[-1]
        annotate(e, (HIGH, f"IFEO-Debugger gesetzt (Start von {exe} wird umgeleitet)"))
    return entries


def _collect_registry_run(errors: Errors) -> List[Entry]:
    """Registry-Autostart aus HKLM und allen geladenen Benutzer-Hives."""
    if winreg is None:
        return []

    entries: List[Entry] = []
    hklm = winreg.HKEY_LOCAL_MACHINE

    for subkey, kind in _MACHINE_RUN_KEYS:
        entries += _read_values(hklm, "HKLM", subkey, subkey, kind, None, None, errors)
    winlogon = _read_values(hklm, "HKLM", _WINLOGON, _WINLOGON, "winlogon", None, None, errors,
                            only=("Shell", "Userinit"))

    users = {sid: user for sid, user, _ in _profiles(errors)}
    sids = _loaded_user_sids(errors)
    if sids is None:
        # Fallback: nur der aktuelle (ggf. elevated) Benutzer
        for subkey, kind in _USER_RUN_KEYS:
            entries += _read_values(winreg.HKEY_CURRENT_USER, "HKCU", subkey, subkey, kind,
                                    None, None, errors)
    else:
        for sid in sids:
            for subkey, kind in _USER_RUN_KEYS:
                entries += _read_values(winreg.HKEY_USERS, "HKU", f"{sid}\\{subkey}",
                                        f"{sid}\\{subkey}", kind, users.get(sid), sid, errors)
            # benutzerspezifische Shell-Ersetzung
            winlogon += _read_values(winreg.HKEY_USERS, "HKU", f"{sid}\\{_WINLOGON}",
                                     f"{sid}\\{_WINLOGON}", "winlogon", users.get(sid), sid, errors,
                                     only=("Shell",))

    for e in entries:
        annotate(e, assess(e["command"]))
    for e in winlogon:
        annotate(e, _assess_winlogon(e))

    return entries + winlogon + _collect_ifeo(errors)


# --- Autostart-Ordner ----------------------------------------------------------

def _startup_folders(errors: Errors) -> List[Tuple[str, str | None, str]]:
    """(scope, Benutzer, Ordner) – alle Profile + All Users."""
    folders: List[Tuple[str, str | None, str]] = []
    profiles = _profiles(errors) if winreg is not None else []
    for _sid, user, path in profiles:
        if path:
            folders.append(("user", user, os.path.join(path, _STARTUP_REL)))
    if not folders and os.environ.get("APPDATA"):
        appdata = os.environ["APPDATA"]
        folders.append(("user", os.environ.get("USERNAME"),
                        os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
    if os.environ.get("ProgramData"):
        folders.append(("all_users", None, os.path.join(
            os.environ["ProgramData"], r"Microsoft\Windows\Start Menu\Programs\Startup")))
    return folders


def _resolve_lnks(paths: List[str], errors: Errors) -> Dict[str, Tuple[str | None, str | None]]:
    """.lnk-Pfad -> (Ziel, Argumente) über WScript.Shell (ein PowerShell-Aufruf)."""
    if not paths:
        return {}
    script = (
        "$sh = New-Object -ComObject WScript.Shell; "
        "@($env:SYSINFO_LNK_FILES -split \"`n\" | Where-Object { $_ } | ForEach-Object { "
        "$l = $sh.CreateShortcut($_); "
        "[PSCustomObject]@{ Path=$_; Target=$l.TargetPath; Arguments=$l.Arguments } }) "
        "| ConvertTo-Json -Compress"
    )
    # Pfade per Umgebungsvariable statt String-Interpolation (Quotes im Pfad)
    env = dict(os.environ, SYSINFO_LNK_FILES="\n".join(paths))
    try:
        completed = _run_powershell(script, timeout=30, env=env)
        data = _parse_ps_json(completed)
    except Exception as e:
        _err(errors, "startup:lnk", e, "startup_folders")
        return {}
    if completed.stderr and completed.stderr.strip():
        _err(errors, "startup:lnk", "stderr", "startup_folders", msg=_stderr_summary(completed.stderr))
    out: Dict[str, Tuple[str | None, str | None]] = {}
    for item in _as_list(data):
        if isinstance(item, dict) and item.get("Path"):
            out[item["Path"]] = (item.get("Target") or None, item.get("Arguments") or None)
    return out


def _collect_startup_folders(errors: Errors) -> List[Entry]:
    """Einträge der Autostart-Ordner aller Profile; .lnk-Ziele aufgelöst."""
    entries: List[Entry] = []

    for scope, user, folder in _startup_folders(errors):
        try:
            with os.scandir(folder) as it:
                items = list(it)
        except FileNotFoundError:
            continue
        except OSError as e:
            # z. B. fremdes Profil ohne Adminrechte
            _err(errors, f"startup:{folder}", e, "startup_folders")
            continue
        for item in items:
            if item.name.lower() == "desktop.ini":
                continue
            entries.append({
                "scope": scope, "user": user, "folder": folder, "entry": item.name,
                "path": item.path, "target": None, "arguments": None,
            })

    lnk_paths = [e["path"] for e in entries if e["entry"].lower().endswith(".lnk")]
    resolved = _resolve_lnks(lnk_paths, errors) if platform.system() == "Windows" else {}

    for e in entries:
        ext = os.path.splitext(e["entry"])[1].lower()
        if ext == ".lnk":
            e["target"], e["arguments"] = resolved.get(e["path"], (None, None))
            result = assess_command(e["target"], e["arguments"]) if e["target"] else (None, None)
        elif ext in _EXEC_EXTS:
            result = (HIGH, "ausführbare Datei/Skript direkt im Autostart-Ordner")
        else:
            # Pfad des Eintrags selbst zu prüfen ist sinnlos (der Ordner liegt
            # nie in Temp/Downloads) – bewertet werden Ziel bzw. Dateityp
            result = (None, None)
        annotate(e, result)

    return entries


# --- Geplante Aufgaben -----------------------------------------------------------

_TASKS_SCRIPT = (
    "Get-ScheduledTask | ForEach-Object { $t = $_; "
    "$acts = @($t.Actions | ForEach-Object { [PSCustomObject]@{ "
    "Execute=$_.Execute; Arguments=$_.Arguments; ClassId=$_.ClassId; Data=$_.Data } }); "
    "[PSCustomObject]@{ Name=$t.TaskName; Path=$t.TaskPath; State=[string]$t.State; "
    "Author=$t.Author; Actions=$acts } } | ConvertTo-Json -Depth 4 -Compress"
)


def _task_action(raw: Dict[str, Any]) -> Entry:
    execute = raw.get("Execute") or None
    class_id = raw.get("ClassId") or None
    return {
        "type": "exec" if execute else ("com" if class_id else "other"),
        "execute": execute,
        "arguments": raw.get("Arguments") or None,
        "execute_resolved": _resolve_exec(execute),
        "class_id": class_id,
        "data": raw.get("Data") or None,
    }


def _collect_scheduled_tasks(errors: Errors) -> List[Entry]:
    """Geplante Aufgaben via PowerShell (Get-ScheduledTask) inkl. aller Aktionen."""
    try:
        completed = _run_powershell(_TASKS_SCRIPT, timeout=60)
    except Exception as e:
        _err(errors, "scheduled_tasks", e, "scheduled_tasks", total=True)
        return []

    try:
        data = _parse_ps_json(completed)
    except ValueError as e:
        _err(errors, "scheduled_tasks", "JSONDecodeError", "scheduled_tasks", total=True, msg=str(e))
        return []

    stderr = _stderr_summary(completed.stderr)
    if data is None:
        if completed.returncode != 0 or stderr:
            _err(errors, "scheduled_tasks", f"ExitCode {completed.returncode}", "scheduled_tasks",
                 total=True, msg=stderr)
        return []
    if stderr:
        # z. B. einzelne Tasks ohne Leserecht – Liste trotzdem verwertbar
        _err(errors, "scheduled_tasks:stderr", "stderr", "scheduled_tasks", msg=stderr)

    tasks: List[Entry] = []
    for t in _as_list(data):
        if not isinstance(t, dict):
            continue
        path = t.get("Path") or ""
        actions = [_task_action(a) for a in _as_list(t.get("Actions")) if isinstance(a, dict)]
        first_exec = next((a for a in actions if a["type"] == "exec"), None)
        entry: Entry = {
            "name": t.get("Name"),
            "path": path,
            "state": t.get("State"),
            "author": t.get("Author"),
            # erste Exec-Aktion als Kurzform (Abwärtskompatibilität, Anzeige)
            "execute": first_exec["execute"] if first_exec else None,
            "arguments": first_exec["arguments"] if first_exec else None,
            "execute_resolved": first_exec["execute_resolved"] if first_exec else None,
            "actions": actions,
            # \Microsoft\... sind die mitgelieferten Windows-Aufgaben
            "is_microsoft": path.startswith("\\Microsoft\\"),
        }
        annotate(entry, combine(
            combine([assess_command(a["execute"], a["arguments"]),
                     assess_command(a["execute_resolved"], a["arguments"])])
            for a in actions if a["type"] == "exec"
        ))
        tasks.append(entry)

    return tasks


# --- Dienste und Treiber -----------------------------------------------------------

def _collect_autostart_services(errors: Errors) -> List[Entry]:
    """
    Dienste mit automatischem Start.

    Felder werden einzeln abgefragt statt über `as_dict()`: dieses liest auch
    die Beschreibung und wirft bei einer kaputten Description – der Dienst
    fehlte dann still.
    """
    if not hasattr(psutil, "win_service_iter"):
        return []

    try:
        service_iter = list(psutil.win_service_iter())
    except Exception as e:
        _err(errors, "services", e, "services", total=True)
        return []

    services: List[Entry] = []
    for svc in service_iter:
        name = svc.name()
        try:
            start_type = svc.start_type()
        except Exception as e:
            _err(errors, f"service:{name}", e, "services")
            continue
        if start_type != "automatic":
            continue

        fields: Dict[str, Any] = {}
        failed: List[str] = []
        for field in ("display_name", "binpath", "username", "status"):
            try:
                fields[field] = getattr(svc, field)()
            except Exception:
                fields[field] = None
                failed.append(field)
        if failed:
            _err(errors, f"service:{name}", "QueryFailed", "services",
                 msg=f"nicht lesbar: {', '.join(failed)}")

        entry: Entry = {
            "name": name,
            "display_name": fields["display_name"],
            "start_type": start_type,
            "status": fields["status"],
            "binpath": fields["binpath"],
            "username": fields["username"],
        }
        annotate(entry, assess(entry["binpath"]))
        services.append(entry)

    return services


def _collect_drivers(errors: Errors) -> List[Entry]:
    """Kernel-/Dateisystem-Treiber mit Start boot/system/automatic (Registry)."""
    if winreg is None:
        return []
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        root = _open(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError as e:
        _err(errors, "drivers", e, "drivers", total=True)
        return []

    drivers: List[Entry] = []
    with root:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            try:
                with _open(root, name) as k:
                    values: Dict[str, Any] = {}
                    for v in ("Type", "Start", "ImagePath", "DisplayName"):
                        try:
                            values[v] = winreg.QueryValueEx(k, v)[0]
                        except OSError:
                            values[v] = None
            except OSError as e:
                _err(errors, f"driver:{name}", e, "drivers")
                continue

            dtype = values["Type"] if isinstance(values["Type"], int) else None
            start = values["Start"] if isinstance(values["Start"], int) else None
            if dtype not in _DRIVER_TYPES or start not in _DRIVER_STARTS:
                continue
            image_path = values["ImagePath"] if isinstance(values["ImagePath"], str) else None
            entry: Entry = {
                "name": name,
                "display_name": values["DisplayName"] if isinstance(values["DisplayName"], str) else None,
                "image_path": image_path,
                "start": _DRIVER_STARTS[start],
                "type": _DRIVER_TYPES[dtype],
            }
            annotate(entry, assess(image_path))
            drivers.append(entry)

    return drivers


# --- Gesamt --------------------------------------------------------------------

def _summary(groups: Dict[str, List[Entry]]) -> Dict[str, int]:
    items = [it for group in groups.values() for it in group]
    return {
        "registry_run_count": len(groups["registry_run"]),
        "startup_items_count": len(groups["startup_folders"]),
        "scheduled_tasks_count": len(groups["scheduled_tasks"]),
        "autostart_services_count": len(groups["services"]),
        "drivers_count": len(groups["drivers"]),
        "suspicious_count": sum(1 for it in items if it.get("suspicious")),
        "low_suspicion_count": sum(1 for it in items if it.get("suspicion_level") == LOW),
    }


def get_persistence() -> Dict[str, Any]:
    """
    Sammelt Windows-Autostart-Persistenzmechanismen.

    Rückgabeformat:
    {
        "supported": bool,
        "registry_run":    [ {hive, key_path, name, command, kind, user, sid, ...}, ... ],
        "startup_folders": [ {scope, user, folder, entry, path, target, arguments, ...}, ... ],
        "scheduled_tasks": [ {name, path, state, author, execute, arguments,
                              execute_resolved, actions, is_microsoft, ...}, ... ],
        "services":        [ {name, display_name, start_type, status, binpath,
                              username, ...}, ... ],
        "drivers":         [ {name, display_name, image_path, start, type, ...}, ... ],
        "summary":         { registry_run_count, startup_items_count,
                             scheduled_tasks_count, autostart_services_count,
                             drivers_count, suspicious_count, low_suspicion_count },
        "errors":          [ {source, error, msg, category, total}, ... ],
    }
    "..." = suspicious, suspicion_level ("high"/"low"/None), suspicious_reason
    """
    errors: Errors = []

    if platform.system() != "Windows":
        empty: Dict[str, List[Entry]] = {k: [] for k in
                                         ("registry_run", "startup_folders", "scheduled_tasks", "services", "drivers")}
        _err(errors, "persistence", "Unsupported", "all", total=True, msg="Nur unter Windows verfügbar.")
        return {"supported": False, **empty, "summary": _summary(empty), "errors": errors}

    groups: Dict[str, List[Entry]] = {
        "registry_run": _collect_registry_run(errors),
        "startup_folders": _collect_startup_folders(errors),
        "scheduled_tasks": _collect_scheduled_tasks(errors),
        "services": _collect_autostart_services(errors),
        "drivers": _collect_drivers(errors),
    }

    return {"supported": True, **groups, "summary": _summary(groups), "errors": errors}
