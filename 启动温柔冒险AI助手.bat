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

echo [WenRou AI Support Studio] Starting server with %PY_BIN% ...
%PY_BIN% run_server.py %*
pause
