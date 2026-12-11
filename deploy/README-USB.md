# IR-Tool – USB-Einsatz (Embedded Python, offline)

Dieser Stick enthält das System-Analyse-/IR-Triage-Tool mit einer mitgelieferten
**Embedded-Python-Umgebung**. Es läuft **ohne Installation und ohne Internet**
auf einem Windows-Zielrechner. Der Quellcode liegt offen unter `app\` – der
Kunde kann nachvollziehen, was ausgeführt wird (keine eingefrorene Binary).

## Inhalt

```
python\            Embedded-Python + vendored Pakete (psutil, py-cpuinfo, nvidia-ml-py)
app\               Tool-Quellcode (systeminfo.py, collectors\, diff.py, ioc.py, ...)
out\               Ausgabeordner (Reports/JSON landen hier, je Lauf ein Unterordner)
run.bat            Field-Launcher (Doppelklick)
iocs.example.txt   Vorlage für eine IOC-Liste
README-USB.md      diese Datei
```

## Einsatz beim Kunden

1. Stick einstecken.
2. **`run.bat` per Doppelklick** starten.
3. Die UAC-Abfrage mit **Ja** bestätigen (Adminrechte = volle Sichtbarkeit bei
   Persistenz, Diensten, fremden Prozessen und Verbindungen). Ohne Admin läuft
   es trotzdem, meldet aber ehrlich, wo die Sicht eingeschränkt ist.
4. Ergebnisse liegen danach unter `out\<HOSTNAME>_<Zeitstempel>\`:
   - `report_<HOSTNAME>.html` – lesbarer Report mit Severity-Hervorhebung
   - `<HOSTNAME>.json` – vollständiger Rohdaten-Snapshot (auch als Baseline nutzbar)
5. Die letzte Zeile von `run.bat` fasst das Ergebnis zusammen:
   - `Fertig - keine Befunde.` (Exit-Code 0)
   - `Fertig - BEFUNDE gefunden …` (Exit-Code 1): IOC-Treffer oder als
     verdächtig markierte Einträge – Report prüfen
   - `FEHLER oder unvollstaendiger Lauf …` (Exit-Code 2): z. B. Ausgabe nicht
     schreibbar, `iocs.txt` unlesbar oder ein Datensammler ausgefallen

Alle Ausgaben werden **auf den Stick** geschrieben – auf die Zielplatte wird
nichts geschrieben.

### IOC-Abgleich (optional)

Lege eine Datei **`iocs.txt`** neben `run.bat` (Format siehe
`iocs.example.txt`: je Zeile ein Hash/IP/Dateiname). `run.bat` erkennt sie
automatisch und nimmt die Treffer in den Report auf.

### Veränderungserkennung (Diff)

Den JSON-Snapshot eines früheren Laufs als Baseline mitnehmen und manuell
vergleichen:

```
python\python.exe app\systeminfo.py --diff pfad\zur\baseline.json --report out\diff.html
```

Der Diff-Report listet die konkreten neuen/verschwundenen Einträge. Eine
neue Baseline mit `--json` muss einen anderen Dateinamen haben als die alte
(sonst bricht das Tool ab, statt die Baseline zu überschreiben).

## Wichtige Hinweise für den Einsatz

- **Antiviren-/EDR-Reaktion einplanen.** Datei-Hashing und der enthaltene
  Portscanner können auf dem Zielsystem Alarme auslösen. Vorab mit dem Kunden
  abstimmen.
- **Footprint:** Das Tool läuft auf einem *laufenden* System und verändert
  dadurch unvermeidlich etwas Zustand (Prozesserstellung, Zugriffszeiten). Für
  Triage ist das üblich; wenn es streng forensisch sein muss, vorher ein Image
  ziehen.
- **Offline:** Das Tool baut von sich aus **keine** Internetverbindung auf. Die
  einzige Netzwerkfunktion ist der optionale Portscan gegen ein Ziel, das du
  selbst angibst.
- **Architektur:** Dieser Build ist für `amd64` (x64). Für ARM64- oder 32-Bit-
  Ziele einen passenden Build erstellen (siehe unten).

## Neu bauen / aktualisieren (auf dem Build-Rechner, einmalig online)

```
powershell -ExecutionPolicy Bypass -File deploy\build_usb.ps1
```

Das lädt das passende Embeddable-Python und vendort die in `requirements.txt`
gepinnten Pakete. Danach den Inhalt von `dist\usb\` auf den Stick kopieren.
Für andere Architektur: `-Arch arm64` bzw. `-Arch win32`.
