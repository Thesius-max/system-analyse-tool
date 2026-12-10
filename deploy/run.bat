@echo off
setlocal enabledelayedexpansion
REM ============================================================
REM  IR-Tool Field-Launcher (Embedded Python, offline)
REM  - fordert Administratorrechte an (volle Sichtbarkeit)
REM  - schreibt Report + JSON in einen zeitgestempelten Ordner
REM    unter out\ AUF DEM STICK (nichts auf die Zielplatte)
REM  - liegt eine Datei iocs.txt neben dieser run.bat, wird sie
REM    automatisch fuer den IOC-Abgleich verwendet
REM ============================================================

REM --- Self-Elevation (UAC) ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [i] Fordere Administratorrechte an ...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "ROOT=%~dp0"
set "PY=%ROOT%python\python.exe"
set "APP=%ROOT%app\systeminfo.py"

if not exist "%PY%" (
    echo [!] Embedded Python nicht gefunden: %PY%
    echo     Wurde der komplette Stick-Inhalt kopiert?
    pause
    exit /b 1
)

REM Zeitstempel locale-unabhaengig via PowerShell
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "TS=%%i"
set "OUTDIR=%ROOT%out\%COMPUTERNAME%_%TS%"
mkdir "%OUTDIR%" 2>nul

set "HTML=%OUTDIR%\report_%COMPUTERNAME%.html"
set "JSON=%OUTDIR%\%COMPUTERNAME%.json"

echo.
echo [+] Host    : %COMPUTERNAME%
echo [+] Ausgabe : %OUTDIR%
echo [+] Analyse laeuft ...
echo.

if exist "%ROOT%iocs.txt" (
    echo [i] IOC-Liste gefunden: iocs.txt
    "%PY%" -s -B "%APP%" --ioc "%ROOT%iocs.txt" --report "%HTML%" --json "%JSON%"
) else (
    "%PY%" -s -B "%APP%" --report "%HTML%" --json "%JSON%"
)

echo.
echo [+] Fertig.
echo     Report: %HTML%
echo     JSON  : %JSON%
echo.
pause
endlocal
