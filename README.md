# System-Analyse-Tool

Ein Python-Tool zur lokalen Systemanalyse mit integriertem TCP-Portscanner.
Gedacht für die Analyse eigener Systeme und Netzwerke (Lernprojekt im Bereich
defensive Sicherheit / Systemadministration).

## Funktionen

- **Systeminfos**: OS, CPU (inkl. Auslastung pro Kern), RAM, Festplatte,
  Netzwerk-Interfaces (IP/MAC), GPU (Windows via WMI, sonst pynvml/NVIDIA)
- **Prozessanalyse**: listet laufende Prozesse und markiert auffällige
  (z. B. Programme, die aus `Temp`- oder `Downloads`-Ordnern laufen);
  Prozesse ohne lesbaren Pfad (AccessDenied) werden separat als "unbekannt"
  gezählt
- **Netzwerkverbindungen**: offene Sockets verknüpft mit der besitzenden
  PID/dem Prozess; hebt lauschende Sockets (mögliche Backdoors) und aktive
  Verbindungen (mögliche C2-Beacons) hervor. Vollständige Prozesszuordnung
  fremder Verbindungen kann erhöhte Rechte erfordern.
- **Persistenz-Enumeration** (nur Windows): Registry-Run-Keys, Autostart-Ordner,
  geplante Aufgaben und Auto-Start-Dienste; Einträge mit Pfad in
  `temp`/`tmp`/`downloads` werden als verdächtig markiert.
- **IOC-Abgleich**: gleicht den aktuellen Zustand gegen eine IOC-Liste ab —
  SHA256/MD5 von Executables (laufende Prozesse + geplante Aufgaben), Remote-IPs
  der Verbindungen (C2) und Dateinamen. Siehe `iocs.example.txt` für das Format.
- **Report-Export**: schreibt einen IR-Report als Markdown oder HTML (Format per
  Dateiendung) mit Severity-Hervorhebung; bezieht IOC-Treffer mit ein, falls
  `--ioc` mitläuft.
- **TCP-Portscanner**: paralleler Connect-Scan mit flexibler Portangabe
  (`1-1024`, `22,80,443`, Kombinationen)
- **JSON-Export** aller Ergebnisse für die Weiterverarbeitung

## Installation

```
pip install -r requirements.txt
```

Benötigt Python 3.10+ (wegen `X | None`-Typannotationen).
`nvidia-ml-py` ist optional — ohne das Paket werden einfach keine GPU-Daten
über den NVIDIA-Fallback geliefert (unter Windows greift weiterhin WMI).

## Nutzung

```
# Vollständige Systemanalyse im Terminal
python systeminfo.py

# Analyse zusätzlich als JSON speichern (dient zugleich als Baseline)
python systeminfo.py --json baseline.json

# Aktuellen Zustand gegen eine frühere Baseline vergleichen
# (zeigt neue/verschwundene Listener, Persistenz-Einträge und Prozesse)
python systeminfo.py --diff baseline.json

# Aktuellen Zustand gegen eine IOC-Liste abgleichen (Hash/IP/Dateiname)
python systeminfo.py --ioc iocs.example.txt

# IR-Report schreiben (Markdown oder HTML je nach Endung; mit IOC-Sektion)
python systeminfo.py --report report.md
python systeminfo.py --ioc iocs.example.txt --report report.html

# Diff und zugleich neue Baseline schreiben
python systeminfo.py --diff baseline.json --json baseline_neu.json

# Portscan (Standard: Ports 1-1024)
python systeminfo.py --scan-ports 192.168.1.1

# Portscan mit eigener Portliste
python systeminfo.py --scan-ports 192.168.1.1 --ports 22,80,443,8000-8100
```

## Aufbau

| Datei / Paket    | Inhalt                                                     |
| ---------------- | ---------------------------------------------------------- |
| `systeminfo.py`  | Schlanker CLI-Einstiegspunkt (Argumente, Orchestrierung)   |
| `collectors/`    | Passive Host-Datensammler, je Quelle ein Modul (os, cpu, memory, disk, network, network_connections, persistence, gpu, processes); jede Funktion liefert ein JSON-fähiges Dict, `collect_system_info()` führt sie zusammen |
| `report.py`      | Terminal-Ausgabe-Layer: rendert die Daten-Dicts menschenlesbar |
| `report_export.py` | Datei-Report-Layer: rendert einen Snapshot nach Markdown/HTML mit Severity |
| `diff.py`        | Vergleicht zwei Snapshots (Baseline vs. aktuell) und meldet neue/verschwundene Einträge je IR-Kategorie |
| `ioc.py`         | Gleicht einen Snapshot gegen eine IOC-Liste ab (Hash/IP/Dateiname) |
| `port_scan.py`   | Aktiver TCP-Portscanner (ThreadPool, strukturierte Ergebnisse) |
| `tests/`         | Unit-Tests (stdlib `unittest`)                             |

Erweiterung um neue Datenquellen: ein Modul in `collectors/` anlegen, die
Funktion in `collect_system_info()` (`collectors/__init__.py`) eintragen und
die Ausgabe in `report.py` ergänzen.

## Tests

```
python -m unittest discover -s tests -t .
```

Reine stdlib, keine Zusatzpakete nötig (läuft auch unter pytest, falls
installiert).

## Portabler Einsatz (USB, offline)

Für den IR-Feldeinsatz gibt es unter `deploy/` einen Build, der das Tool mit
einer mitgelieferten **Embedded-Python-Umgebung** bündelt – läuft ohne
Installation und ohne Internet auf einem Windows-Zielrechner, Quellcode bleibt
lesbar (keine eingefrorene Binary):

```
powershell -ExecutionPolicy Bypass -File deploy\build_usb.ps1
```

Erzeugt `dist\usb\` (auf den Stick kopieren). Vor Ort `run.bat` starten – es
fordert Adminrechte an und schreibt Report + JSON nach `out\` auf den Stick.
Details und Feld-Hinweise: `deploy/README-USB.md`.

## Hinweis

Den Portscanner nur gegen eigene Systeme oder mit ausdrücklicher Erlaubnis
einsetzen.
