@echo off
setlocal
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

set "IOCARG="
if exist "%ROOT%iocs.txt" (
    echo [i] IOC-Liste gefunden: iocs.txt
    set "IOCARG=--ioc "%ROOT%iocs.txt""
)

"%PY%" -s -B "%APP%" %IOCARG% --report "%HTML%" --json "%JSON%"
set "RC=%errorlevel%"

echo.
REM Exit-Codes von systeminfo.py: 0 = ohne Befund, 1 = Befunde, 2 = Fehler
if "%RC%"=="0" (
    echo [+] Fertig - keine Befunde.
) else if "%RC%"=="1" (
    echo [!] Fertig - BEFUNDE gefunden ^(IOC-Treffer/verdaechtige Eintraege^). Report pruefen!
) else (
    echo [!] FEHLER oder unvollstaendiger Lauf ^(Exit-Code %RC%^). Ausgabe oben pruefen!
)
echo     Report: %HTML%
echo     JSON  : %JSON%
echo.
pause
endlocal & exit /b %RC%
