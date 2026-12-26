@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY_BIN="
if exist "%USERPROFILE%\miniforge3\python.exe" set "PY_BIN=%USERPROFILE%\miniforge3\python.exe"
if "%PY_BIN%"=="" (
  where py >nul 2>&1 && set "PY_BIN=py -3.12"
)
if "%PY_BIN%"=="" set "PY_BIN=python"

set "CF_BIN=%~dp0data\bin\cloudflared.exe"
if not exist "%CF_BIN%" (
  echo [1/3] Downloading official cloudflared binary...
  if not exist "%~dp0data\bin" mkdir "%~dp0data\bin"
  curl.exe -fL --retry 3 -o "%CF_BIN%" "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
)

echo [2/3] Ensuring local WenRou AI Support Studio (127.0.0.1:18960) is running...
powershell -NoProfile -Command "if (-not (Get-NetTCPConnection -LocalPort 18960 -State Listen -ErrorAction SilentlyContinue)) { Start-Process -FilePath '%PY_BIN%' -ArgumentList 'run_server.py','--config','config.local.json','--host','0.0.0.0','--port','18960' -WorkingDirectory '%~dp0' -WindowStyle Minimized; Start-Sleep -Seconds 2 }"

echo [3/3] Opening Cloudflare HTTPS public tunnel (watch for https://*.trycloudflare.com)...
"%CF_BIN%" tunnel --url http://127.0.0.1:18960 --protocol http2 --no-autoupdate
pause
