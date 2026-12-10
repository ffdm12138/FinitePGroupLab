@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul

set "ROOT_DIR=%~dp0"
set "STOP_FLAG=%ROOT_DIR%campaign\STOP"

echo [CAMPAIGN STOP SIGNAL] Creating stop flag at:
echo   %STOP_FLAG%

echo MANUAL_USER_STOP_REQUESTED > "%STOP_FLAG%"

echo.
echo =================================================================
echo   STOP FLAG PLACED SUCCESSFULLY.
echo =================================================================
echo   Supervisor will detect this flag at turn boundary.
echo   Actions performed on stop:
echo     1. No new turns will be launched.
echo     2. Registry and documentation will be reconciled.
echo     3. Safe local git checkpoint will preserve uncommitted work.
echo     4. Heartbeat and supervisor state will be finalized.
echo     5. Process will exit cleanly (code 0).
echo =================================================================
echo.
exit /b 0
