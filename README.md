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

# Analyse zusätzlich als JSON speichern
python systeminfo.py --json report.json

# Portscan (Standard: Ports 1-1024)
python systeminfo.py --scan-ports 192.168.1.1

# Portscan mit eigener Portliste
python systeminfo.py --scan-ports 192.168.1.1 --ports 22,80,443,8000-8100
```

## Aufbau

| Datei                 | Inhalt                                          |
| --------------------- | ----------------------------------------------- |
| `systeminfo.py`       | CLI-Einstiegspunkt, sammelt alle Infos          |
| `process_analysis.py` | Prozessliste + Heuristik für auffällige Prozesse |
| `port_scan.py`        | TCP-Portscanner (ThreadPool, strukturierte Ergebnisse) |

## Hinweis

Den Portscanner nur gegen eigene Systeme oder mit ausdrücklicher Erlaubnis
einsetzen.
