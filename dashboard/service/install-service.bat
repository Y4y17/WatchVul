@echo off
setlocal EnableExtensions
chcp 65001 >nul

rem Install WatchVuln as Windows services using NSSM.
rem Place nssm.exe into <project>\tools\nssm.exe or add it to PATH.
rem Run this script as Administrator.

cd /d "%~dp0.."
set "DASH=%CD%"
set "ROOT=%DASH%\.."

net session >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Please run this script as Administrator.
  exit /b 1
)

set "NSSM="
where nssm >nul 2>&1 && set "NSSM=nssm"
if exist "%ROOT%\tools\nssm.exe" set "NSSM=%ROOT%\tools\nssm.exe"
if not defined NSSM (
  echo [ERROR] NSSM not found.
  echo         Download nssm.exe and put it in: %ROOT%\tools\nssm.exe
  exit /b 1
)

set "NODE_EXE="
for /f "delims=" %%i in ('where node 2^>nul') do if not defined NODE_EXE set "NODE_EXE=%%i"
if not defined NODE_EXE (
  echo [ERROR] node.exe not found in PATH.
  exit /b 1
)

if not exist "%ROOT%\watchvuln.exe" (
  echo [ERROR] watchvuln.exe not found in %ROOT%
  exit /b 1
)

if not exist "%DASH%\dist\index.html" (
  echo [INFO] Frontend build not found, running npm run build ...
  pushd "%DASH%" && call npm run build && popd
  if errorlevel 1 (
    echo [ERROR] Frontend build failed.
    exit /b 1
  )
)

if not exist "%ROOT%\logs" mkdir "%ROOT%\logs"

echo [INFO] Removing existing WatchVuln services ...
for %%S in (WatchVulnCollector WatchVulnAPI WatchVulnWeb) do "%NSSM%" remove %%S confirm >nul 2>&1

echo [INFO] Installing WatchVulnCollector ...
"%NSSM%" install WatchVulnCollector "%ROOT%\watchvuln.exe" >nul
"%NSSM%" set WatchVulnCollector AppDirectory "%ROOT%"
"%NSSM%" set WatchVulnCollector Start SERVICE_AUTO_START
"%NSSM%" set WatchVulnCollector AppStdout "%ROOT%\logs\collector.out.log"
"%NSSM%" set WatchVulnCollector AppStderr "%ROOT%\logs\collector.err.log"
"%NSSM%" set WatchVulnCollector AppRotateFiles 1
"%NSSM%" set WatchVulnCollector AppRotateOnline 1
"%NSSM%" set WatchVulnCollector AppRotateDelay 3600
"%NSSM%" set WatchVulnCollector AppRotateBytes 5242880
"%NSSM%" set WatchVulnCollector AppExit Default Restart
"%NSSM%" set WatchVulnCollector RestartDelay 3000

echo [INFO] Installing WatchVulnAPI ...
"%NSSM%" install WatchVulnAPI "%NODE_EXE%" >nul
"%NSSM%" set WatchVulnAPI AppParameters "\"%DASH%\server\api.js\""
"%NSSM%" set WatchVulnAPI AppDirectory "%DASH%"
"%NSSM%" set WatchVulnAPI Start SERVICE_AUTO_START
"%NSSM%" set WatchVulnAPI AppStdout "%ROOT%\logs\api.out.log"
"%NSSM%" set WatchVulnAPI AppStderr "%ROOT%\logs\api.err.log"
"%NSSM%" set WatchVulnAPI AppRotateFiles 1
"%NSSM%" set WatchVulnAPI AppRotateOnline 1
"%NSSM%" set WatchVulnAPI AppRotateDelay 3600
"%NSSM%" set WatchVulnAPI AppRotateBytes 5242880
"%NSSM%" set WatchVulnAPI AppExit Default Restart
"%NSSM%" set WatchVulnAPI RestartDelay 3000

echo [INFO] Installing WatchVulnWeb ...
"%NSSM%" install WatchVulnWeb "%NODE_EXE%" >nul
"%NSSM%" set WatchVulnWeb AppParameters "\"%DASH%\server\web.js\""
"%NSSM%" set WatchVulnWeb AppDirectory "%DASH%"
"%NSSM%" set WatchVulnWeb Start SERVICE_AUTO_START
"%NSSM%" set WatchVulnWeb DependOnService WatchVulnAPI
"%NSSM%" set WatchVulnWeb AppStdout "%ROOT%\logs\web.out.log"
"%NSSM%" set WatchVulnWeb AppStderr "%ROOT%\logs\web.err.log"
"%NSSM%" set WatchVulnWeb AppRotateFiles 1
"%NSSM%" set WatchVulnWeb AppRotateOnline 1
"%NSSM%" set WatchVulnWeb AppRotateDelay 3600
"%NSSM%" set WatchVulnWeb AppRotateBytes 5242880
"%NSSM%" set WatchVulnWeb AppExit Default Restart
"%NSSM%" set WatchVulnWeb RestartDelay 3000

echo [INFO] Starting services ...
net start WatchVulnCollector >nul
net start WatchVulnAPI >nul
net start WatchVulnWeb >nul

echo.
echo [OK] Services installed and started.
echo      Web:  http://127.0.0.1:5173/
echo      API:  http://127.0.0.1:8787/api/health
echo      Logs: %ROOT%\logs
exit /b 0
