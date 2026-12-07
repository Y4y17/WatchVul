@echo off
setlocal EnableExtensions
chcp 65001 >nul

rem Show WatchVuln Windows service status.

cd /d "%~dp0.."
set "ROOT=%CD%\.."

set "NSSM="
where nssm >nul 2>&1 && set "NSSM=nssm"
if exist "%ROOT%\tools\nssm.exe" set "NSSM=%ROOT%\tools\nssm.exe"
if not defined NSSM (
  echo [ERROR] NSSM not found.
  exit /b 1
)

for %%S in (WatchVulnCollector WatchVulnAPI WatchVulnWeb) do (
  echo.
  echo === %%S ===
  "%NSSM%" status %%S
)

echo.
echo Logs: %ROOT%\logs
pause
