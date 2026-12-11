"""
report_export – Datei-Report-Layer (Markdown / HTML).

Zweiter Ausgabe-Layer neben report.py (Terminal): rendert einen
`collect_system_info()`-Snapshot – optional angereichert um IOC- und
Diff-Ergebnisse – in einen lesbaren IR-Report mit Severity-Hervorhebung.

Aufbau: `build_report()` erzeugt eine formatneutrale Liste von `Section`s;
`render_markdown()` / `render_html()` serialisieren sie. So liegt die
Inhaltslogik genau einmal vor, unabhängig vom Zielformat. Keine externe
Abhängigkeit (HTML wird direkt erzeugt, nicht aus Markdown konvertiert).
"""

import errno
import html
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from report import format_diff_entry

SEV_INFO = "info"
SEV_WARN = "warn"
SEV_HIGH = "high"

_SEV_RANK = {SEV_INFO: 0, SEV_WARN: 1, SEV_HIGH: 2}
_SEV_LABEL = {SEV_INFO: "INFO", SEV_WARN: "WARN", SEV_HIGH: "HOCH"}

_MAX_ROWS = 50  # Zeilen-/Listen-Obergrenze pro Abschnitt
_DIFF_ITEMS = 50  # je Kategorie und Richtung


@dataclass
class Section:
    title: str
    severity: str = SEV_INFO
    kv: List[Tuple[str, str]] = field(default_factory=list)
    bullets: List[str] = field(default_factory=list)
    table: Optional[Tuple[List[str], List[List[str]]]] = None


@dataclass
class Report:
    title: str
    meta: List[Tuple[str, str]]
    sections: List[Section]


def _why(item: Dict[str, Any]) -> str:
    reason = item.get("suspicious_reason")
    return f" ({reason})" if reason else ""


def _bytes_to_gb(value: Any) -> str:
    try:
        return f"{round(int(value) / (1024 ** 3), 2)} GB"
    except (TypeError, ValueError):
        return "—"


def build_report(
    snapshot: Dict[str, Any],
    ioc_result: Optional[Dict[str, Any]] = None,
    diff_result: Optional[Dict[str, Any]] = None,
) -> Report:
    """Baut die formatneutrale Report-Struktur aus einem Snapshot."""
    os_info = snapshot.get("os", {})
    cpu = snapshot.get("cpu", {})
    mem = snapshot.get("memory", {})
    disk = snapshot.get("disk", {})
    nc = snapshot.get("network_connections", {})
    persistence = snapshot.get("persistence", {})
    proc = snapshot.get("processes", {})

    hostname = os_info.get("hostname", "?")
    susp_persist = persistence.get("summary", {}).get("suspicious_count", 0)
    susp_proc = proc.get("summary", {}).get("suspicious_count", 0)
    ioc_hits = ioc_result["summary"]["total_matches"] if ioc_result else 0

    if ioc_hits:
        overall = SEV_HIGH
    elif susp_persist or susp_proc:
        overall = SEV_WARN
    else:
        overall = SEV_INFO

    # Fehlgeschlagene Collector -> Beweislage unvollständig, mindestens WARN
    collector_errors = snapshot.get("collector_errors") or []
    if collector_errors and _SEV_RANK[overall] < _SEV_RANK[SEV_WARN]:
        overall = SEV_WARN
    # Veränderungen gegenüber der Baseline -> mindestens WARN
    if diff_result and diff_result.get("valid"):
        d_sum = diff_result.get("summary", {})
        if (d_sum.get("total_added", 0) or d_sum.get("total_removed", 0)) \
                and _SEV_RANK[overall] < _SEV_RANK[SEV_WARN]:
            overall = SEV_WARN

    sections: List[Section] = []

    # --- Findings (Zusammenfassung) ---
    sections.append(
        Section(
            "Findings",
            overall,
            kv=[
                ("IOC-Treffer", str(ioc_hits) if ioc_result else "— (kein --ioc)"),
                ("Verdächtige Persistenz", str(susp_persist)),
                ("Verdächtige Prozesse", str(susp_proc)),
                ("Lauschende Sockets", str(nc.get("summary", {}).get("listening_count", 0))),
                ("Unbekannte Prozesse", str(proc.get("summary", {}).get("unknown_count", 0))),
                ("Collector-Fehler", str(len(collector_errors))),
            ] + ([("Diff-Änderungen", str(diff_result["summary"].get("total_added", 0)
                                           + diff_result["summary"].get("total_removed", 0)))]
                 if diff_result and diff_result.get("valid") else []),
        )
    )

    # --- Collector-Fehler (unvollständige Daten) ---
    if collector_errors:
        sections.append(
            Section(
                "Collector-Fehler",
                SEV_WARN,
                bullets=[
                    f"{e.get('collector')}: {e.get('error')} – {e.get('msg')}"
                    for e in collector_errors[:_MAX_ROWS]
                ],
            )
        )

    # --- System ---
    sections.append(
        Section(
            "System",
            SEV_INFO,
            kv=[
                ("OS", f"{os_info.get('os', '?')} {os_info.get('os_release', '')} ({os_info.get('architecture', '')})"),
                ("CPU", f"{cpu.get('name', '?')} – {cpu.get('physical_cores', '?')} physisch / {cpu.get('logical_cores', '?')} logisch"),
                ("RAM", f"{_bytes_to_gb(mem.get('used_bytes'))} / {_bytes_to_gb(mem.get('total_bytes'))} ({mem.get('percent_used', '?')} %)"),
                ("Disk", f"{disk.get('mount_point', '?')} – {_bytes_to_gb(disk.get('used_bytes'))} / {_bytes_to_gb(disk.get('total_bytes'))} ({disk.get('percent_used', '?')} %)"),
            ],
        )
    )

    # --- Netzwerk-Interfaces ---
    net = snapshot.get("network", [])
    if net:
        rows = [[i.get("name", ""), i.get("mac") or "", i.get("ipv4") or ""] for i in net[:_MAX_ROWS]]
        sections.append(Section("Netzwerk-Interfaces", SEV_INFO, table=(["Interface", "MAC", "IPv4"], rows)))

    # --- Netzwerkverbindungen ---
    nc_summary = nc.get("summary", {})
    listening = nc.get("listening", [])
    listen_rows = [
        [c.get("proto", ""), f"{c.get('local_address')}:{c.get('local_port')}", c.get("process") or "?", str(c.get("pid"))]
        for c in listening[:_MAX_ROWS]
    ]
    sections.append(
        Section(
            "Netzwerkverbindungen",
            SEV_INFO,
            kv=[
                ("Gesamt", str(nc_summary.get("total", 0))),
                ("Lauschend", str(nc_summary.get("listening_count", 0))),
                ("Aktiv", str(nc_summary.get("established_count", 0))),
                ("Ohne Prozess", str(nc_summary.get("without_process", 0))),
            ],
            table=(["Proto", "Lokal", "Prozess", "PID"], listen_rows) if listen_rows else None,
        )
    )

    # --- Persistenz ---
    if persistence.get("supported", False):
        p_summary = persistence.get("summary", {})
        susp_bullets: List[str] = []
        for entry in persistence.get("registry_run", []):
            if entry.get("suspicious"):
                who = f" [{entry['user']}]" if entry.get("user") else ""
                susp_bullets.append(f"Registry {entry.get('hive')}{who} {entry.get('kind', 'run')}: "
                                    f"{entry.get('name')} → {entry.get('command')}{_why(entry)}")
        for entry in persistence.get("startup_folders", []):
            if entry.get("suspicious"):
                target = f" → {entry['target']}" if entry.get("target") else ""
                susp_bullets.append(f"Autostart ({entry.get('user') or entry.get('scope')}) "
                                    f"{entry.get('entry')}{target}{_why(entry)}")
        for t in persistence.get("scheduled_tasks", []):
            if t.get("suspicious"):
                susp_bullets.append(f"Task {t.get('path')}{t.get('name')} → {t.get('execute')}{_why(t)}")
        for s in persistence.get("services", []):
            if s.get("suspicious"):
                susp_bullets.append(f"Dienst {s.get('name')} → {s.get('binpath')}{_why(s)}")
        for d in persistence.get("drivers", []):
            if d.get("suspicious"):
                susp_bullets.append(f"Treiber {d.get('name')} → {d.get('image_path')}{_why(d)}")
        p_errors = persistence.get("errors", [])
        partial_errors = [e for e in p_errors if not e.get("total")]
        for e in p_errors:
            if e.get("total"):
                susp_bullets.append(f"Fehlgeschlagen: {e.get('source')} – {e.get('error')}")

        sections.append(
            Section(
                "Persistenz / Autostart",
                SEV_WARN if susp_bullets else SEV_INFO,
                kv=[
                    ("Registry-Autostart", str(p_summary.get("registry_run_count", 0))),
                    ("Autostart-Ordner", str(p_summary.get("startup_items_count", 0))),
                    ("Geplante Aufgaben", str(p_summary.get("scheduled_tasks_count", 0))),
                    ("Auto-Dienste", str(p_summary.get("autostart_services_count", 0))),
                    ("Treiber", str(p_summary.get("drivers_count", 0))),
                    ("Verdächtig", str(p_summary.get("suspicious_count", 0))),
                    ("Auffällig (niedrig)", str(p_summary.get("low_suspicion_count", 0))),
                    ("Nicht lesbare Quellen", str(len(partial_errors))),
                ],
                bullets=susp_bullets[:_MAX_ROWS],
            )
        )

    # --- Prozesse ---
    p_summary = proc.get("summary", {})
    susp_rows = [
        [str(p.get("pid")), p.get("name") or "", p.get("exe") or "", p.get("suspicious_reason") or ""]
        for p in proc.get("suspicious", [])[:_MAX_ROWS]
    ]
    sections.append(
        Section(
            "Prozesse",
            SEV_WARN if susp_proc else SEV_INFO,
            kv=[
                ("Gesamt", str(p_summary.get("total_processes", 0))),
                ("Verdächtig", str(susp_proc)),
                ("Unbekannt", str(p_summary.get("unknown_count", 0))),
            ],
            table=(["PID", "Name", "Pfad", "Grund"], susp_rows) if susp_rows else None,
        )
    )

    # --- IOC-Abgleich (optional) ---
    if ioc_result:
        counts = ioc_result.get("ioc_counts", {})
        i_summary = ioc_result.get("summary", {})
        skipped = (
            f"Netzwerkpfad {i_summary.get('skipped_remote', 0)}, "
            f"%VAR% {i_summary.get('skipped_unresolved', 0)}, "
            f"relativ {i_summary.get('skipped_relative', 0)}, "
            f"nicht gefunden {i_summary.get('skipped_not_found', 0)}"
        )
        match_bullets = [
            f"[{m.get('type')}] {m.get('ioc')} – {m.get('where')}: {m.get('detail', {}).get('name') or m.get('detail', {}).get('process') or '?'}"
            for m in ioc_result.get("matches", [])[:_MAX_ROWS]
        ]
        sections.append(
            Section(
                "IOC-Abgleich",
                SEV_HIGH if ioc_hits else SEV_INFO,
                kv=[
                    ("IOCs (sha256/md5/ip/filename)", f"{counts.get('sha256', 0)}/{counts.get('md5', 0)}/{counts.get('ip', 0)}/{counts.get('filename', 0)}"),
                    ("Dateien gehasht", str(i_summary.get("files_hashed", 0))),
                    ("Nicht gehasht", skipped),
                    ("Nicht erkannte IOC-Zeilen", str(len(ioc_result.get("unrecognized", [])))),
                    ("Treffer", str(ioc_hits)),
                ],
                bullets=match_bullets + [
                    f"Nicht erkannt, Zeile {u.get('line')}: {u.get('token')} – {u.get('reason')}"
                    for u in ioc_result.get("unrecognized", [])[:10]
                ],
            )
        )

    # --- Snapshot-Diff (optional) ---
    if diff_result and diff_result.get("valid"):
        d_summary = diff_result.get("summary", {})
        diff_bullets: List[str] = [f"Warnung: {w}" for w in diff_result.get("warnings", [])]
        for cid, cat in diff_result.get("categories", {}).items():
            if cat.get("unavailable"):
                diff_bullets.append(f"{cat.get('label', cid)}: nicht vergleichbar ({cat.get('reason')})")
                continue
            if cat.get("incomplete"):
                diff_bullets.append(f"{cat.get('label', cid)}: unvollständig verglichen")
            n_add = len(cat.get("added", []))
            n_rem = len(cat.get("removed", []))
            if n_add or n_rem:
                diff_bullets.append(f"{cat.get('label', cid)}: +{n_add} / -{n_rem}")
            # konkrete Einträge – ein Diff-Report ohne sie ist nicht prüfbar
            for sign, key in (("+", "added"), ("−", "removed")):
                items = cat.get(key, [])
                for item in items[:_DIFF_ITEMS]:
                    diff_bullets.append(f"{sign} {cat.get('label', cid)}: {format_diff_entry(cid, item)}")
                if len(items) > _DIFF_ITEMS:
                    diff_bullets.append(f"{sign} {cat.get('label', cid)}: … und {len(items) - _DIFF_ITEMS} weitere")
        total_changes = d_summary.get("total_added", 0) + d_summary.get("total_removed", 0)
        sections.append(
            Section(
                "Snapshot-Diff",
                SEV_WARN if total_changes else SEV_INFO,
                kv=[
                    ("Neu", str(d_summary.get("total_added", 0))),
                    ("Verschwunden", str(d_summary.get("total_removed", 0))),
                ],
                bullets=diff_bullets,
            )
        )

    meta = [
        ("Host", hostname),
        ("Erstellt", datetime.now().isoformat(timespec="seconds")),
        ("Schweregrad", _SEV_LABEL[overall]),
    ]
    return Report(title=f"IR-Report – {hostname}", meta=meta, sections=sections)


# --- Markdown ---------------------------------------------------------------

def _md_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: List[str], rows: List[List[str]]) -> List[str]:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        out.append("| " + " | ".join(_md_cell(c) for c in r) + " |")
    return out


def render_markdown(report: Report) -> str:
    lines: List[str] = [f"# {report.title}", ""]
    for key, val in report.meta:
        lines.append(f"- **{key}:** {val}")
    lines.append("")

    for sec in report.sections:
        prefix = "" if sec.severity == SEV_INFO else f"[{_SEV_LABEL[sec.severity]}] "
        lines.append(f"## {prefix}{sec.title}")
        lines.append("")
        for key, val in sec.kv:
            lines.append(f"- **{key}:** {val}")
        if sec.kv:
            lines.append("")
        for b in sec.bullets:
            lines.append(f"- {b}")
        if sec.bullets:
            lines.append("")
        if sec.table:
            headers, rows = sec.table
            lines.extend(_md_table(headers, rows))
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# --- HTML -------------------------------------------------------------------

_HTML_STYLE = """
body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#222;max-width:60rem}
h1{margin-bottom:.2rem}
.meta{color:#555;font-size:.9rem;margin-bottom:1.5rem}
section{border-left:4px solid #bbb;padding:.3rem 1rem;margin:1rem 0;border-radius:.2rem}
.sev-high{border-color:#c0392b;background:#fdf0ef}
.sev-warn{border-color:#e67e22;background:#fef6ee}
.sev-info{border-color:#bbb;background:#fafafa}
table{border-collapse:collapse;margin:.5rem 0}
td,th{border:1px solid #ddd;padding:.2rem .5rem;text-align:left;font-size:.85rem}
th{background:#f0f0f0}
.kv{font-size:.9rem}
.badge{font-size:.7rem;font-weight:bold;padding:.1rem .4rem;border-radius:.2rem;color:#fff;margin-left:.4rem}
.badge-high{background:#c0392b}.badge-warn{background:#e67e22}.badge-info{background:#888}
""".strip()


def _esc(value: Any) -> str:
    return html.escape(str(value))


def _html_table(headers: List[str], rows: List[List[str]]) -> str:
    out = ["<table>", "<tr>" + "".join(f"<th>{_esc(h)}</th>" for h in headers) + "</tr>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in r) + "</tr>")
    out.append("</table>")
    return "".join(out)


def render_html(report: Report) -> str:
    out: List[str] = [
        "<!DOCTYPE html>",
        '<html lang="de"><head><meta charset="utf-8">',
        f"<title>{_esc(report.title)}</title>",
        f"<style>{_HTML_STYLE}</style></head><body>",
        f"<h1>{_esc(report.title)}</h1>",
        '<div class="meta">' + " &middot; ".join(f"{_esc(k)}: {_esc(v)}" for k, v in report.meta) + "</div>",
    ]

    for sec in report.sections:
        badge = f'<span class="badge badge-{sec.severity}">{_SEV_LABEL[sec.severity]}</span>'
        out.append(f'<section class="sev-{sec.severity}">')
        out.append(f"<h2>{_esc(sec.title)}{badge}</h2>")
        if sec.kv:
            out.append('<table class="kv">')
            for key, val in sec.kv:
                out.append(f"<tr><th>{_esc(key)}</th><td>{_esc(val)}</td></tr>")
            out.append("</table>")
        if sec.bullets:
            out.append("<ul>" + "".join(f"<li>{_esc(b)}</li>" for b in sec.bullets) + "</ul>")
        if sec.table:
            headers, rows = sec.table
            out.append(_html_table(headers, rows))
        out.append("</section>")

    out.append("</body></html>")
    return "\n".join(out) + "\n"


# --- Datei schreiben --------------------------------------------------------

def write_report(
    path: str,
    snapshot: Dict[str, Any],
    ioc_result: Optional[Dict[str, Any]] = None,
    diff_result: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Schreibt einen Report; Format wird über die Dateiendung gewählt
    (.html/.htm -> HTML, sonst Markdown). Gibt das gewählte Format zurück.
    """
    report = build_report(snapshot, ioc_result=ioc_result, diff_result=diff_result)

    ext = os.path.splitext(path)[1].lower()
    if ext in (".html", ".htm"):
        text = render_html(report)
        fmt = "html"
    else:
        text = render_markdown(report)
        fmt = "markdown"

    write_text_atomic(path, text)
    return fmt


def write_text_atomic(path: str, text: str) -> None:
    """
    Schreibt Text atomar: erst in eine Temp-Datei im Zielordner, dann
    `os.replace`. Ein Fehler hinterlässt so nie eine halbe/0-Byte-Datei, und
    eine bestehende Datei bleibt bei Fehlschlag unverändert. Nicht
    kodierbare Zeichen (z. B. Surrogate aus Registry-Strings) werden als
    Backslash-Escape geschrieben statt abzubrechen. Wirft OSError (z. B.
    fehlender Ordner, gesperrte Zieldatei) an den Aufrufer weiter.
    """
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        # sonst nennt die Fehlermeldung den internen Temp-Dateinamen
        raise FileNotFoundError(errno.ENOENT, "Zielordner existiert nicht", directory)
    fd, tmp = tempfile.mkstemp(prefix=".~", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
