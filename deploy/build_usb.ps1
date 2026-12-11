<#
build_usb.ps1 - Baut eine portable, transparente, offline-faehige
Embedded-Python-Umgebung fuer das IR-Tool und legt das fertige Stick-Layout
unter dist\usb ab.

Nur der BUILD braucht (einmalig) Internet, um das Embeddable-Python-ZIP und die
Wheels zu laden. Das Ergebnis (dist\usb) laeuft danach komplett offline.

Layout des Ergebnisses:
  dist\usb\
    python\                Embeddable-Python + Lib\site-packages (vendored deps)
    app\                   Tool-Quellcode (lesbar, nicht eingefroren)
    out\                   Ausgabeordner fuer Reports/JSON
    run.bat                Field-Launcher (mit UAC-Elevation)
    README-USB.md          Feld-Anleitung
    iocs.example.txt       IOC-Beispieldatei

Aufruf (auf dem Build-Rechner, mit Internet):
  powershell -ExecutionPolicy Bypass -File deploy\build_usb.ps1

Optional:
  -PythonVersion 3.14.4   (Default: Version des aufrufenden 'py')
  -Arch amd64 | arm64 | win32
#>
param(
    [string]$PythonVersion = "",
    [string]$Arch = "amd64",
    [string]$PipPython = "py",
    [string]$OutDir = ""
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $repoRoot "dist\usb" }
$buildDir = Join-Path $repoRoot ".build"

# Python-Version automatisch an den Host angleichen (abi-Kompatibilitaet der Wheels)
if (-not $PythonVersion) {
    $PythonVersion = (& $PipPython -c "import platform;print(platform.python_version())").Trim()
}
$v = [version]$PythonVersion
$tag = "$($v.Major)$($v.Minor)"   # z.B. 314

Write-Host "== IR-Tool USB-Build =="
Write-Host "   Python  : $PythonVersion ($Arch)"
Write-Host "   Ziel    : $OutDir"

New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

# 1) Embeddable-Python laden (falls nicht im Cache)
$zipName = "python-$PythonVersion-embed-$Arch.zip"
$zipPath = Join-Path $buildDir $zipName
if (-not (Test-Path $zipPath)) {
    $url = "https://www.python.org/ftp/python/$PythonVersion/$zipName"
    Write-Host "[1/6] Lade $url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $zipPath
    } catch {
        throw "Download fehlgeschlagen ($url). Pruefe Internet/Version, oder lege das ZIP manuell unter $zipPath ab."
    }
} else {
    Write-Host "[1/6] Embeddable-ZIP bereits vorhanden: $zipPath"
}

# 2) Stick-Layout (frisch)
Write-Host "[2/6] Lege Layout an: $OutDir"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
$pyDir  = Join-Path $OutDir "python"
$appDir = Join-Path $OutDir "app"
New-Item -ItemType Directory -Force -Path $pyDir, $appDir, (Join-Path $OutDir "out") | Out-Null
Expand-Archive -Path $zipPath -DestinationPath $pyDir -Force

# 3) ._pth anpassen: site aktivieren, site-packages und ..\app auf den Pfad.
#    Bei vorhandenem ._pth definiert Python sys.path ausschliesslich hieraus –
#    deshalb muss der App-Ordner explizit aufgenommen werden (..\app relativ
#    zum python-Ordner).
Write-Host "[3/6] Konfiguriere python$tag._pth"
$pthFile = Get-ChildItem -Path $pyDir -Filter "python*._pth" | Select-Object -First 1
$pthContent = @"
python$tag.zip
.
Lib\site-packages
..\app
import site
"@
Set-Content -Path $pthFile.FullName -Value $pthContent -Encoding ASCII

# 4) Abhaengigkeiten in die Embeddable-Umgebung vendoren
Write-Host "[4/6] Vendoring der Abhaengigkeiten (pip --target)"
$sitePackages = Join-Path $pyDir "Lib\site-packages"
New-Item -ItemType Directory -Force -Path $sitePackages | Out-Null
& $PipPython -m pip install --target $sitePackages -r (Join-Path $repoRoot "requirements.txt") --no-compile
if ($LASTEXITCODE -ne 0) { throw "pip install --target ist fehlgeschlagen." }

# 5) Tool-Quellcode kopieren (transparent, lesbar)
Write-Host "[5/6] Kopiere Tool-Quellcode nach app\"
$files = @(
    "systeminfo.py", "port_scan.py", "host_discovery.py", "traffic_capture.py",
    "diff.py", "ioc.py",
    "report.py", "report_export.py", "iocs.example.txt"
)
foreach ($f in $files) { Copy-Item (Join-Path $repoRoot $f) $appDir -Force }
Copy-Item (Join-Path $repoRoot "collectors") $appDir -Recurse -Force

# 6) Launcher + Doku an den Stick-Root
Write-Host "[6/6] Kopiere run.bat, README-USB.md, iocs.example.txt"
Copy-Item (Join-Path $PSScriptRoot "run.bat") $OutDir -Force
Copy-Item (Join-Path $PSScriptRoot "README-USB.md") $OutDir -Force
Copy-Item (Join-Path $repoRoot "iocs.example.txt") $OutDir -Force

Write-Host ""
Write-Host "Fertig. Inhalt von $OutDir auf den USB-Stick kopieren."
Write-Host "Schnelltest (offline):  & '$pyDir\python.exe' '$appDir\systeminfo.py' --help"
