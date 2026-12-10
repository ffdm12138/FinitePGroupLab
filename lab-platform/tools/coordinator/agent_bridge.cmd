@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
set PYTHONIOENCODING=utf-8

set "SCRIPT_DIR=%~dp0"
set "BRIDGE_PY=%SCRIPT_DIR%agent_bridge.py"

REM Configure an absolute Python executable; no implicit PATH fallback.
set "PY_BIN=%FPG_PYTHON%"
if not exist "%PY_BIN%" (
    >&2 echo VERIFIED_PYTHON311_REQUIRED
    exit /b 127
)
"%PY_BIN%" -B -X utf8 "%BRIDGE_PY%" %*
exit /b %ERRORLEVEL%
