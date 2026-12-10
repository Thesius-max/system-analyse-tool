"""
diff – Vergleich zweier System-Snapshots.

Macht aus Einzelmessungen eine Veränderungserkennung: Was ist seit der
Baseline neu (potenzielle Kompromittierung) oder verschwunden? Fokus auf die
IR-relevanten Kategorien – lauschende Sockets, Persistenz, Prozesse.

Eingabe sind zwei Dicts im Format von `collectors.collect_system_info()`
(typisch: die Baseline aus einem früheren `--json`-Lauf, der aktuelle Zustand
aus einem frischen Lauf).

Identität pro Kategorie ist bewusst PID-unabhängig (PIDs ändern sich über
Reboots), damit ein neuer Eintrag wirklich „neu" bedeutet und nicht nur eine
neue Prozess-ID. Volatile Kategorien (aktive Verbindungen) werden absichtlich
nicht verglichen.
"""

import json
from typing import Any, Callable, Dict, List, Optional, Tuple

Item = Dict[str, Any]
KeyFunc = Callable[[Item], Tuple]


# --- Quellen-Getter: liefern die Liste der Kategorie oder None, wenn die
#     Kategorie im Snapshot gar nicht vorhanden ist (z. B. alte Baseline). ---

def _get_listening(snap: Dict[str, Any]) -> Optional[List[Item]]:
    nc = snap.get("network_connections")
    return nc.get("listening", []) if isinstance(nc, dict) else None


def _persist_getter(sub: str) -> Callable[[Dict[str, Any]], Optional[List[Item]]]:
    def getter(snap: Dict[str, Any]) -> Optional[List[Item]]:
        p = snap.get("persistence")
        return p.get(sub, []) if isinstance(p, dict) else None
    return getter


def _get_processes(snap: Dict[str, Any]) -> Optional[List[Item]]:
    pr = snap.get("processes")
    return pr.get("all", []) if isinstance(pr, dict) else None


# --- Identitätsfunktionen pro Kategorie ---

def _key_listening(c: Item) -> Tuple:
    return (c.get("proto"), c.get("local_address"), c.get("local_port"), c.get("process"))


def _key_registry(e: Item) -> Tuple:
    return (e.get("hive"), e.get("key_path"), e.get("name"), e.get("command"))


def _key_startup(e: Item) -> Tuple:
    return (e.get("scope"), e.get("entry"), e.get("path"))


def _key_task(t: Item) -> Tuple:
    # execute mit einbeziehen: gleicher Task-Name mit neuem Ziel (Hijack)
    # erscheint so als ein entfernter + ein neuer Eintrag.
    return (t.get("path"), t.get("name"), t.get("execute"), t.get("arguments"))


def _key_service(s: Item) -> Tuple:
    return (s.get("name"), s.get("binpath"), s.get("start_type"))


def _key_process(p: Item) -> Tuple:
    # PID-unabhängig: Identität ist (Name, exe-Pfad) -> neue exe = Signal.
    return (p.get("name"), p.get("exe"))


# (id, Label, Getter, Identitätsfunktion)
CATEGORY_SPECS: list[tuple[str, str, Callable, KeyFunc]] = [
    ("listening", "Lauschende Sockets", _get_listening, _key_listening),
    ("registry_run", "Registry-Run", _persist_getter("registry_run"), _key_registry),
    ("startup_folders", "Autostart-Ordner", _persist_getter("startup_folders"), _key_startup),
    ("scheduled_tasks", "Geplante Aufgaben", _persist_getter("scheduled_tasks"), _key_task),
    ("services", "Auto-Start-Dienste", _persist_getter("services"), _key_service),
    ("processes", "Prozesse (nach exe)", _get_processes, _key_process),
]


# Kategorie -> Snapshot-Schlüssel des liefernden Collectors. Ist dieser in
# Baseline oder aktuellem Lauf fehlgeschlagen (`collector_errors`), ist die
# Kategorie nicht vergleichbar (sonst erschiene der leere Fallback als
# "alles entfernt" bzw. "alles neu").
CATEGORY_SOURCE: Dict[str, str] = {
    "listening": "network_connections",
    "registry_run": "persistence",
    "startup_folders": "persistence",
    "scheduled_tasks": "persistence",
    "services": "persistence",
    "processes": "processes",
}


def _failed_collectors(snap: Dict[str, Any]) -> set:
    errs = snap.get("collector_errors")
    if not isinstance(errs, list):
        return set()
    return {e.get("collector") for e in errs if isinstance(e, dict)}


def _index(items: List[Item], key_func: KeyFunc) -> Dict[Tuple, Item]:
    """Baut identity -> item (dedupliziert mehrfach laufende gleiche Prozesse)."""
    out: Dict[Tuple, Item] = {}
    for it in items:
        try:
            out[key_func(it)] = it
        except Exception:
            continue
    return out


def _diff_lists(baseline_items: List[Item], current_items: List[Item], key_func: KeyFunc) -> Dict[str, List[Item]]:
    base = _index(baseline_items, key_func)
    curr = _index(current_items, key_func)
    added = [curr[k] for k in curr if k not in base]
    removed = [base[k] for k in base if k not in curr]
    return {"added": added, "removed": removed}


def load_baseline(path: str) -> Dict[str, Any]:
    """
    Lädt und validiert eine Baseline (JSON eines früheren Laufs).

    BOM-tolerant (utf-8-sig). Wirft OSError (Datei nicht lesbar) bzw.
    ValueError (kein UTF-8, kein JSON, kein System-Snapshot – z. B. eine
    Portscan-JSON oder `{"os": null}`).
    """
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("os"), dict):
        raise ValueError(
            "kein System-Snapshot (Objekt mit 'os'-Abschnitt erwartet) – evtl. eine Portscan-JSON?"
        )
    return data


def _hostname(snap: Dict[str, Any]) -> Any:
    os_info = snap.get("os")
    return os_info.get("hostname") if isinstance(os_info, dict) else None


def compute_diff(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """
    Vergleicht zwei System-Snapshots.

    Rückgabeformat:
    {
        "valid": bool,
        "error": str | None,
        "baseline_host": str | None,
        "current_host": str | None,
        "categories": {
            "<id>": {"label": str, "unavailable": bool,
                     "added": [item, ...], "removed": [item, ...]},
            ...
        },
        "unavailable_categories": [str, ...],   # nicht in der Baseline / Collector-Fehler
        "summary": {"total_added": int, "total_removed": int},
    }
    """
    if not isinstance(baseline, dict) or "os" not in baseline:
        return {
            "valid": False,
            "error": "Baseline ist kein System-Snapshot (kein 'os'-Schlüssel) – "
                     "evtl. eine Portscan-JSON?",
            "categories": {},
            "unavailable_categories": [],
            "summary": {"total_added": 0, "total_removed": 0},
        }

    categories: Dict[str, Any] = {}
    unavailable: List[str] = []
    total_added = 0
    total_removed = 0

    failed = _failed_collectors(baseline) | _failed_collectors(current)

    for cid, label, getter, key_func in CATEGORY_SPECS:
        base_list = getter(baseline)
        curr_list = getter(current)

        if base_list is None or CATEGORY_SOURCE.get(cid) in failed:
            # Kategorie in der (älteren) Baseline nicht vorhanden oder ihr
            # Collector ist fehlgeschlagen -> nicht als "alles neu/entfernt"
            # werten, sondern als nicht vergleichbar markieren.
            categories[cid] = {"label": label, "unavailable": True, "added": [], "removed": []}
            unavailable.append(label)
            continue

        d = _diff_lists(base_list, curr_list or [], key_func)
        d["label"] = label
        d["unavailable"] = False
        categories[cid] = d
        total_added += len(d["added"])
        total_removed += len(d["removed"])

    return {
        "valid": True,
        "error": None,
        "baseline_host": _hostname(baseline),
        "current_host": _hostname(current),
        "categories": categories,
        "unavailable_categories": unavailable,
        "summary": {"total_added": total_added, "total_removed": total_removed},
    }
