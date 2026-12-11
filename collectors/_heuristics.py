"""
Gemeinsame Pfad-/Befehls-Heuristik für Prozesse und Persistenz.

Vorher gab es zwei abweichende Implementierungen (processes.py arbeitete auf
normalisierten Pfaden, persistence.py auf rohen Befehls-Strings). Jetzt prüfen
beide dieselben Marker und liefern zusätzlich Stufe und Grund.

Stufen:
- "high": Ablageorte, aus denen legitime Software praktisch nie startet
  (Temp, Downloads). Nur diese Stufe setzt `suspicious=True` und zählt in
  `suspicious_count` – sonst würde jeder Report WARN (Defender liegt z. B. in
  ProgramData).
- "low":  Orte, die von Malware gern genutzt werden, aber auch von legitimer
  Software (ProgramData, AppData\\Roaming, Users\\Public, Papierkorb). Nur
  informativ.

Normalisierung: kleingeschrieben, "/" -> "\\", damit Windows- und
POSIX-Pfade sowie gemischte Trenner gleich behandelt werden. Marker sind von
Trennern umschlossen ("\\temp\\"), damit "Temperature" oder "Downloads2"
nicht anschlagen. Die Env-Var-Form (%temp%) deckt den Fall ab, dass die
Variable selbst der Ordner ist.
"""

from typing import Any, Dict, Iterable, Tuple

HIGH = "high"
LOW = "low"

_RANK = {None: 0, LOW: 1, HIGH: 2}

# (Marker, Stufe, Grund) – Reihenfolge = Priorität innerhalb einer Stufe
_MARKERS: Tuple[Tuple[str, str, str], ...] = (
    ("\\temp\\", HIGH, "Pfad in Temp-Ordner"),
    ("\\tmp\\", HIGH, "Pfad in Temp-Ordner"),
    ("%temp%", HIGH, "Pfad in Temp-Ordner"),
    ("%tmp%", HIGH, "Pfad in Temp-Ordner"),
    ("\\downloads\\", HIGH, "Pfad in Downloads"),
    ("\\$recycle.bin\\", LOW, "Pfad im Papierkorb"),
    ("\\users\\public\\", LOW, "Pfad in Users\\Public"),
    ("%public%", LOW, "Pfad in Users\\Public"),
    ("\\appdata\\roaming\\", LOW, "Pfad in AppData\\Roaming"),
    ("%appdata%", LOW, "Pfad in AppData\\Roaming"),
    ("\\programdata\\", LOW, "Pfad in ProgramData"),
    ("%programdata%", LOW, "Pfad in ProgramData"),
)

# Interpreter/LOLBins: Bei ihnen ist ein verdächtiger Pfad in den *Argumenten*
# das eigentliche Ziel (powershell -File C:\Users\x\Downloads\a.ps1). Bei
# anderen Programmen ist ein solches Argument meist nur eine geöffnete Datei
# (notepad C:\...\Downloads\readme.txt) -> dann nur "low".
SCRIPT_HOSTS = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
})


def _normalise(text: str) -> str:
    return text.lower().replace("/", "\\")


def assess(text: str | None) -> Tuple[str | None, str | None]:
    """(Stufe, Grund) für einen Pfad/Befehl; (None, None), wenn unauffällig."""
    if not text:
        return None, None
    low = _normalise(text)
    best: Tuple[str | None, str | None] = (None, None)
    for marker, level, reason in _MARKERS:
        if marker in low and _RANK[level] > _RANK[best[0]]:
            best = (level, reason)
            if level == HIGH:
                break
    return best


def _basename(path: str) -> str:
    return _normalise(path).strip().strip('"').rsplit("\\", 1)[-1]


def assess_command(executable: str | None, arguments: str | None) -> Tuple[str | None, str | None]:
    """
    Bewertet Programm + Argumente getrennt (Tasks, Prozess-cmdline).

    Das Programm selbst zählt voll. Ein Treffer nur in den Argumenten zählt
    voll, wenn das Programm ein Skript-Host/LOLBin ist, sonst nur "low".
    """
    exe_level, exe_reason = assess(executable)
    arg_level, arg_reason = assess(arguments)

    if arg_level == HIGH and executable and _basename(executable) not in SCRIPT_HOSTS:
        arg_level = LOW
    if arg_reason:
        arg_reason = f"Argument: {arg_reason}"

    if _RANK[arg_level] > _RANK[exe_level]:
        return arg_level, arg_reason
    return exe_level, exe_reason


def combine(results: Iterable[Tuple[str | None, str | None]]) -> Tuple[str | None, str | None]:
    """Höchste Stufe aus mehreren Bewertungen (z. B. mehrere Task-Aktionen)."""
    best: Tuple[str | None, str | None] = (None, None)
    for level, reason in results:
        if _RANK[level] > _RANK[best[0]]:
            best = (level, reason)
    return best


def annotate(entry: Dict[str, Any], result: Tuple[str | None, str | None]) -> Dict[str, Any]:
    """Schreibt suspicious/suspicion_level/suspicious_reason in einen Eintrag."""
    level, reason = result
    entry["suspicious"] = level == HIGH
    entry["suspicion_level"] = level
    entry["suspicious_reason"] = reason
    return entry
