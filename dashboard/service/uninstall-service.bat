@echo off
setlocal EnableExtensions
chcp 65001 >nul

rem Remove WatchVuln Windows services. Run as Administrator.

net session >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Please run this script as Administrator.
  exit /b 1
)

cd /d "%~dp0.."
set "ROOT=%CD%\.."

set "NSSM="
where nssm >nul 2>&1 && set "NSSM=nssm"
if exist "%ROOT%\tools\nssm.exe" set "NSSM=%ROOT%\tools\nssm.exe"
if not defined NSSM (
  echo [ERROR] NSSM not found. Cannot remove services.
  exit /b 1
)

echo [INFO] Stopping WatchVuln services ...
for %%S in (WatchVulnWeb WatchVulnAPI WatchVulnCollector) do net stop %%S >nul 2>&1

echo [INFO] Removing WatchVuln services ...
for %%S in (WatchVulnWeb WatchVulnAPI WatchVulnCollector) do "%NSSM%" remove %%S confirm >nul 2>&1

echo [OK] WatchVuln services removed.
exit /b 0
