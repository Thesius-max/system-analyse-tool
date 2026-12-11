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
  (`1-1024`, `22,80,443`, Kombinationen); Zustand je Port (offen/geschlossen/
  gefiltert/Fehler), ungültige Angaben werden gemeldet; öffentliche Ziele nur
  mit `--allow-public`
- **Geräte-Erkennung** (`--discover`): Ping-Sweep plus ARP-Tabelle im eigenen
  privaten Netz (max. 1024 Adressen)
- **Netzwerk-Mitschnitt** (`--capture`, Windows, Admin): Header des IP-Verkehrs
  dieses Rechners, zu Flows zusammengefasst – keine Nutzdaten
- **JSON-Export** aller Ergebnisse für die Weiterverarbeitung

## Installation

```
py -m pip install -r requirements.txt
```

Benötigt Python 3.10+ (wegen `X | None`-Typannotationen). Unter Windows den
Launcher `py` verwenden – `python` kann auf eine andere Installation ohne die
Pakete zeigen.

| Paket          | Pflicht? | Zweck |
| -------------- | -------- | ----- |
| `psutil`       | ja       | Prozesse, Verbindungen, Dienste, Hardware |
| `py-cpuinfo`   | ja       | CPU-Modell |
| `nvidia-ml-py` | optional | GPU-Fallback (nur NVIDIA); ohne Paket liefert unter Windows weiterhin WMI die GPU-Daten |

## Nutzung

```
# Vollständige Systemanalyse im Terminal
py systeminfo.py

# Analyse zusätzlich als JSON speichern (dient zugleich als Baseline)
py systeminfo.py --json baseline.json

# Aktuellen Zustand gegen eine frühere Baseline vergleichen
# (zeigt neue/verschwundene Listener, Persistenz-Einträge und Prozesse)
py systeminfo.py --diff baseline.json

# Aktuellen Zustand gegen eine IOC-Liste abgleichen (Hash/IP/Dateiname)
py systeminfo.py --ioc iocs.example.txt

# IR-Report schreiben (Markdown oder HTML je nach Endung; mit IOC-Sektion)
py systeminfo.py --report report.md
py systeminfo.py --ioc iocs.example.txt --report report.html

# Diff und zugleich neue Baseline schreiben (nie dieselbe Datei – wird abgelehnt)
py systeminfo.py --diff baseline.json --json baseline_neu.json

# Diff als Report (listet die konkreten neuen/verschwundenen Einträge)
py systeminfo.py --diff baseline.json --report diff.html

# Portscan (Standard: Ports 1-1024)
py systeminfo.py --scan-ports 192.168.1.1

# Portscan mit eigener Portliste, Timeout und Parallelität
py systeminfo.py --scan-ports 192.168.1.1 --ports 22,80,443,8000-8100 --timeout 1 --workers 50

# Aktive Geräte im Heimnetz finden (ohne CIDR: Netz der Standardroute)
py systeminfo.py --discover 192.168.178.0/24

# 30 Sekunden Netzwerk-Header mitschneiden (Admin-Konsole)
py systeminfo.py --capture 30 --json verkehr.json
```

Die Modi `--diff`, `--scan-ports`, `--discover` und `--capture` schließen sich
gegenseitig aus. Optionen, die im gewählten Modus nicht gelten (z. B. `--ports`
ohne `--scan-ports`, `--ioc` außerhalb der Systemanalyse, `--report` in den
Netzwerk-Modi), werden mit einer Fehlermeldung abgelehnt statt still ignoriert.

### Exit-Codes

| Code | Bedeutung |
| ---- | --------- |
| 0    | Lauf vollständig, keine Befunde |
| 1    | Befunde: IOC-Treffer, Diff-Änderungen oder als verdächtig markierte Einträge |
| 2    | Eingabe-/Schreibfehler, ausgefallener Collector oder abgebrochener/abgelehnter Lauf (hat Vorrang vor 1) |

`deploy/run.bat` wertet den Code aus und meldet Befunde bzw. Fehler am Ende.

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
| `host_discovery.py` | Ping-Sweep + ARP-Auswertung im privaten Netz |
| `traffic_capture.py` | Header-Mitschnitt per Raw-Socket (Windows, Admin) |
| `tests/`         | Unit-Tests (stdlib `unittest`)                             |

Erweiterung um neue Datenquellen: ein Modul in `collectors/` anlegen, die
Funktion in `collect_system_info()` (`collectors/__init__.py`) eintragen und
die Ausgabe in `report.py` ergänzen.

## Tests

```
py -m unittest discover -s tests -t .
```

Das Test-Framework ist reine stdlib (`unittest`, läuft auch unter pytest).
Die Tests importieren aber das Paket `collectors`, das `psutil` und
`py-cpuinfo` lädt – vorher also `requirements.txt` installieren.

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

Portscanner, Geräte-Erkennung und Mitschnitt nur in eigenen Netzen/gegen
eigene Systeme oder mit ausdrücklicher Erlaubnis einsetzen. Der Mitschnitt
sieht nur den Verkehr dieses Rechners (plus Broadcast/Multicast); fremden
Verkehr abzufangen ist bewusst nicht vorgesehen.

Ausgabedateien (JSON/HTML/Reports) enthalten Hostnamen, Pfade, Kommandozeilen
und IPs – sie sind per `.gitignore` vom Repository ausgeschlossen.
