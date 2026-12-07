@echo off
chcp 65001 >nul
title WatchVuln 漏洞运营控制台
cd /d "%~dp0"

echo.
echo   ============================================
echo    WATCHVULN  /  漏洞运营控制台
echo   ============================================
echo.

REM 检查 node
where node >nul 2>nul
if errorlevel 1 (
  echo   [错误] 未找到 Node.js，请先安装 Node 22 或更高版本。
  pause
  exit /b 1
)

REM 检查依赖
if not exist "node_modules" (
  echo   首次运行，正在安装依赖，请稍候...
  call npm install
  if errorlevel 1 (
    echo   [错误] 依赖安装失败。
    pause
    exit /b 1
  )
)

echo   正在构建前端...
call npm run build
if errorlevel 1 (
  echo   [错误] 构建失败。
  pause
  exit /b 1
)

echo   正在启动 API 服务 ^(端口 8787^)...
start "WatchVuln-API" /min cmd /c "node --no-warnings server\api.js"

timeout /t 2 /nobreak >nul

echo   正在启动 Web 服务 ^(端口 5173^)...
echo.
echo   --------------------------------------------
echo    访问地址:   http://127.0.0.1:5173/
echo    默认账号:   admin / admin123
echo    API 服务:   http://127.0.0.1:8787
echo    数据库:     ..\vuln_v3.sqlite3
echo    配置文件:   ..\config.yaml
echo   --------------------------------------------
echo.
echo   登录后请尽快修改默认密码。
echo   关闭控制台：关闭本窗口，以及标题为 WatchVuln-API 的最小化窗口。
echo.

start "" "http://127.0.0.1:5173/"
call npm run dev
