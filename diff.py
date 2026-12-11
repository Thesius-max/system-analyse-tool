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
#     Kategorie im Snapshot gar nicht vorhanden ist (z. B. alte Baseline ohne
#     "drivers"). None -> "nicht vergleichbar" statt "alles neu". ---

def _sub_list(snap: Dict[str, Any], section: str, sub: str) -> Optional[List[Item]]:
    sec = snap.get(section)
    if not isinstance(sec, dict):
        return None
    value = sec.get(sub)
    return value if isinstance(value, list) else None


def _getter(section: str, sub: str) -> Callable[[Dict[str, Any]], Optional[List[Item]]]:
    return lambda snap: _sub_list(snap, section, sub)


# --- Identitätsfunktionen pro Kategorie ---

# Windows-Bereich dynamischer Ports (netsh int ipv4 show dynamicport)
_EPHEMERAL_PORTS = range(49152, 65536)


def _key_listening(c: Item) -> Tuple:
    port = c.get("local_port")
    # UDP kennt keine Gegenstelle -> auch Client-Sockets (DNS, QUIC, RTC)
    # zählen als Listener. Deren Ports wechseln von Lauf zu Lauf; im Snapshot
    # bleiben sie vollständig, für die Identität zählt nur "flüchtiger Port".
    # Ein neuer Prozess mit UDP-Sockets bleibt so sichtbar.
    if str(c.get("proto", "")).startswith("UDP") and isinstance(port, int) and port in _EPHEMERAL_PORTS:
        port = "ephemeral"
    return (c.get("proto"), c.get("local_address"), port, c.get("process"))


def _key_registry(e: Item) -> Tuple:
    return (e.get("hive"), e.get("key_path"), e.get("name"), e.get("command"))


def _key_startup(e: Item) -> Tuple:
    # target mit einbeziehen: umgebogene .lnk (gleicher Name, neues Ziel)
    return (e.get("scope"), e.get("entry"), e.get("path"), e.get("target"))


def _task_actions(t: Item) -> Tuple:
    actions = t.get("actions")
    if isinstance(actions, list):
        return tuple(
            (a.get("type"), a.get("execute"), a.get("arguments"), a.get("class_id"))
            for a in actions
        )
    # Snapshots ohne `actions`: nur die erste Exec-Aktion war erfasst
    if t.get("execute"):
        return (("exec", t.get("execute"), t.get("arguments"), None),)
    return ()


def _key_task(t: Item) -> Tuple:
    # Aktionen mit einbeziehen: gleicher Task-Name mit neuem Ziel (Hijack)
    # erscheint als entfernt + neu. state: Aktivieren eines Tasks ist sichtbar.
    return (t.get("path"), t.get("name"), t.get("state"), _task_actions(t))


def _key_service(s: Item) -> Tuple:
    # username: Wechsel des Dienstkontos (z. B. auf LocalSystem) ist ein Signal
    return (s.get("name"), s.get("binpath"), s.get("start_type"), s.get("username"))


def _key_driver(d: Item) -> Tuple:
    return (d.get("name"), d.get("image_path"), d.get("start"))


def _key_process(p: Item) -> Tuple:
    # PID-unabhängig: Identität ist (Name, exe-Pfad) -> neue exe = Signal.
    return (p.get("name"), p.get("exe"))


# (id, Label, Getter, Identitätsfunktion)
CATEGORY_SPECS: list[tuple[str, str, Callable, KeyFunc]] = [
    ("listening", "Lauschende Sockets", _getter("network_connections", "listening"), _key_listening),
    ("registry_run", "Registry-Autostart", _getter("persistence", "registry_run"), _key_registry),
    ("startup_folders", "Autostart-Ordner", _getter("persistence", "startup_folders"), _key_startup),
    ("scheduled_tasks", "Geplante Aufgaben", _getter("persistence", "scheduled_tasks"), _key_task),
    ("services", "Auto-Start-Dienste", _getter("persistence", "services"), _key_service),
    ("drivers", "Treiber (Boot/System/Auto)", _getter("persistence", "drivers"), _key_driver),
    ("processes", "Prozesse (nach exe)", _getter("processes", "all"), _key_process),
]


# Kategorie -> Snapshot-Schlüssel des liefernden Collectors. Ist dieser in
# Baseline oder aktuellem Lauf fehlgeschlagen (`collector_errors`), ist die
# Kategorie nicht vergleichbar (sonst erschiene der leere Fallback als
# "alles entfernt" bzw. "alles neu"). Collector-interne Fehler stehen in
# `<abschnitt>.errors` mit `category` und `total` (siehe _collector_issues).
CATEGORY_SOURCE: Dict[str, str] = {
    "listening": "network_connections",
    "registry_run": "persistence",
    "startup_folders": "persistence",
    "scheduled_tasks": "persistence",
    "services": "persistence",
    "drivers": "persistence",
    "processes": "processes",
}

# Schema-Version (meta.schema) -> Kategorien, deren Form/Identität sich mit
# dieser Version geändert hat. Liegt eine Baseline vor dieser Version, sind
# sie nicht vergleichbar (sonst Flut scheinbarer Änderungen). Snapshots ohne
# `meta` gelten als Schema 1.
SCHEMA_CHANGES: Dict[int, set] = {
    # HKU je SID + neue Orte, Startup aller Profile mit .lnk-Ziel, Tasks mit
    # allen Aktionen + state im Schlüssel, UDP-Listener
    2: {"listening", "registry_run", "startup_folders", "scheduled_tasks"},
}


def _failed_collectors(snap: Dict[str, Any]) -> set:
    errs = snap.get("collector_errors")
    if not isinstance(errs, list):
        return set()
    return {e.get("collector") for e in errs if isinstance(e, dict)}


def _collector_issues(snap: Dict[str, Any], cid: str) -> Tuple[List[str], List[str]]:
    """
    (totale, partielle) Fehlermeldungen eines Collectors für eine Kategorie.

    total   = Aufzählung ganz fehlgeschlagen -> nicht vergleichbar
    partiell = einzelne Quellen unlesbar (z. B. fremder Hive ohne Admin)
              -> trotzdem vergleichen, aber als unvollständig kennzeichnen
    Fehler ohne `category` (ältere Snapshots) werden ignoriert.
    """
    section = snap.get(CATEGORY_SOURCE.get(cid, ""))
    errs = section.get("errors") if isinstance(section, dict) else None
    total: List[str] = []
    partial: List[str] = []
    for e in errs if isinstance(errs, list) else []:
        if not isinstance(e, dict) or e.get("category") not in (cid, "all"):
            continue
        text = f"{e.get('source')}: {e.get('error')}"
        (total if e.get("total") else partial).append(text)
    return total, partial


def _schema(snap: Dict[str, Any]) -> int:
    meta = snap.get("meta")
    schema = meta.get("schema") if isinstance(meta, dict) else None
    return schema if isinstance(schema, int) else 1


def _is_admin(snap: Dict[str, Any]) -> Optional[bool]:
    meta = snap.get("meta")
    return meta.get("is_admin") if isinstance(meta, dict) else None


def _index(items: List[Item], key_func: KeyFunc) -> Tuple[Dict[Tuple, Item], int]:
    """Baut identity -> item (dedupliziert gleiche Prozesse); zählt unlesbare Einträge."""
    out: Dict[Tuple, Item] = {}
    skipped = 0
    for it in items:
        try:
            out[key_func(it)] = it
        except (AttributeError, TypeError):
            # kein Dict bzw. nicht hashbarer Wert (z. B. Liste statt String)
            skipped += 1
    return out, skipped


def _diff_lists(baseline_items: List[Item], current_items: List[Item], key_func: KeyFunc) -> Dict[str, Any]:
    base, skipped_base = _index(baseline_items, key_func)
    curr, skipped_curr = _index(current_items, key_func)
    added = [curr[k] for k in curr if k not in base]
    removed = [base[k] for k in base if k not in curr]
    return {"added": added, "removed": removed, "skipped": skipped_base + skipped_curr}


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


def _unavailable_reason(cid: str, baseline: Dict[str, Any], current: Dict[str, Any],
                        base_list: Any, curr_list: Any, failed: set,
                        schema_changed: set) -> Optional[str]:
    if CATEGORY_SOURCE.get(cid) in failed:
        return "Collector-Fehler"
    if cid in schema_changed:
        return "Baseline mit anderer Tool-Version erstellt (Format geändert)"
    if base_list is None:
        return "fehlt in der Baseline"
    if curr_list is None:
        return "fehlt im aktuellen Lauf"
    total = _collector_issues(baseline, cid)[0] + _collector_issues(current, cid)[0]
    if total:
        return "Aufzählung fehlgeschlagen (" + "; ".join(total[:3]) + ")"
    return None


def compute_diff(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """
    Vergleicht zwei System-Snapshots.

    Rückgabeformat:
    {
        "valid": bool,
        "error": str | None,
        "baseline_host": str | None,
        "current_host": str | None,
        "warnings": [str, ...],          # z. B. abweichender Rechtekontext
        "categories": {
            "<id>": {"label": str,
                     "unavailable": bool, "reason": str | None,
                     "incomplete": bool, "notes": [str, ...],
                     "added": [item, ...], "removed": [item, ...],
                     "skipped": int},     # unlesbare Einträge
            ...
        },
        "unavailable_categories": [str, ...],   # Labels, nicht vergleichbar
        "incomplete_categories": [str, ...],    # Labels, verglichen aber lückenhaft
        "summary": {"total_added": int, "total_removed": int},
    }
    """
    if not isinstance(baseline, dict) or "os" not in baseline:
        return {
            "valid": False,
            "error": "Baseline ist kein System-Snapshot (kein 'os'-Schlüssel) – "
                     "evtl. eine Portscan-JSON?",
            "warnings": [],
            "categories": {},
            "unavailable_categories": [],
            "incomplete_categories": [],
            "summary": {"total_added": 0, "total_removed": 0},
        }

    categories: Dict[str, Any] = {}
    unavailable: List[str] = []
    incomplete: List[str] = []
    warnings: List[str] = []
    total_added = 0
    total_removed = 0

    failed = _failed_collectors(baseline) | _failed_collectors(current)

    s_base, s_curr = _schema(baseline), _schema(current)
    schema_changed: set = set()
    for version in range(min(s_base, s_curr) + 1, max(s_base, s_curr) + 1):
        schema_changed |= SCHEMA_CHANGES.get(version, set())
    if s_base != s_curr:
        warnings.append(
            f"Baseline (Format {s_base}) und aktueller Lauf (Format {s_curr}) stammen von "
            "unterschiedlichen Tool-Versionen – betroffene Kategorien werden nicht verglichen."
        )

    a_base, a_curr = _is_admin(baseline), _is_admin(current)
    if a_base is not None and a_curr is not None and a_base != a_curr:
        warnings.append(
            f"Rechtekontext weicht ab (Baseline Admin={a_base}, aktuell Admin={a_curr}) – "
            "Einträge können scheinbar neu oder verschwunden sein."
        )

    for cid, label, getter, key_func in CATEGORY_SPECS:
        base_list = getter(baseline)
        curr_list = getter(current)

        reason = _unavailable_reason(cid, baseline, current, base_list, curr_list, failed, schema_changed)
        if reason:
            categories[cid] = {
                "label": label, "unavailable": True, "reason": reason,
                "incomplete": False, "notes": [], "added": [], "removed": [], "skipped": 0,
            }
            unavailable.append(label)
            continue

        d = _diff_lists(base_list, curr_list, key_func)
        notes = [f"Baseline: {m}" for m in _collector_issues(baseline, cid)[1]]
        notes += [f"Aktuell: {m}" for m in _collector_issues(current, cid)[1]]
        d.update({
            "label": label, "unavailable": False, "reason": None,
            "incomplete": bool(notes), "notes": notes,
        })
        if notes:
            incomplete.append(label)
        categories[cid] = d
        total_added += len(d["added"])
        total_removed += len(d["removed"])

    return {
        "valid": True,
        "error": None,
        "baseline_host": _hostname(baseline),
        "current_host": _hostname(current),
        "warnings": warnings,
        "categories": categories,
        "unavailable_categories": unavailable,
        "incomplete_categories": incomplete,
        "summary": {"total_added": total_added, "total_removed": total_removed},
    }
