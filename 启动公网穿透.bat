@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PYW_BIN="
if exist "%USERPROFILE%\miniforge3\pythonw.exe" set "PYW_BIN=%USERPROFILE%\miniforge3\pythonw.exe"
if "%PYW_BIN%"=="" (
  where pythonw >nul 2>&1 && set "PYW_BIN=pythonw"
)
if "%PYW_BIN%"=="" set "PYW_BIN=python"

set "CF_BIN=%~dp0data\bin\cloudflared.exe"
if not exist "%CF_BIN%" (
  echo [1/3] Downloading official cloudflared binary...
  if not exist "%~dp0data\bin" mkdir "%~dp0data\bin"
  curl.exe -fL --retry 3 -o "%CF_BIN%" "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
)

echo [2/3] Launching detached supervisor (port 18960 + Cloudflare HTTPS tunnel)...
powershell -NoProfile -Command "$cmd = '\"%PYW_BIN%\" -m wenrou_support.daemon_supervisor --config \"%~dp0config.local.json\" --host 0.0.0.0 --port 18960 --with-tunnel'; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd; CurrentDirectory = '%~dp0' } | Out-Null"

echo [3/3] Waiting for public HTTPS link...
powershell -NoProfile -Command "for($i=0;$i -lt 20;$i++){ if(Test-Path '%~dp0data\tunnel_url.txt'){ $u=(Get-Content '%~dp0data\tunnel_url.txt' -Raw).Trim(); if($u){ Write-Host ('Public URL: ' + $u); break } }; Start-Sleep -Seconds 1 }"
pause
