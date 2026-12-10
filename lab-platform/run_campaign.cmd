@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
set PYTHONIOENCODING=utf-8

set "ROOT_DIR=%~dp0"
cd /d "%ROOT_DIR%"
REM Historical thesis-only runner. Default goal uses native host, not agy CLI.
if /I not "%~1"=="--status" if /I not "%ALLOW_LEGACY_SUPERVISOR%"=="1" (
    echo LEGACY_SUPERVISOR_DISABLED: use docs\reference\program-goal-prompt.md
    exit /b 2
)

REM Find python
if defined CAMPAIGN_PYTHON if exist "%CAMPAIGN_PYTHON%" (
    set "PY_BIN=%CAMPAIGN_PYTHON%"
    goto :init
)
if exist "C:\ProgramData\miniconda3\python.exe" (
    set "PY_BIN=C:\ProgramData\miniconda3\python.exe"
    goto :init
)
if defined CONDA_PREFIX if exist "%CONDA_PREFIX%\python.exe" (
    set "PY_BIN=%CONDA_PREFIX%\python.exe"
    goto :init
)
set "PY_BIN=python"

:init
echo =================================================================
echo   FINITE P-GROUPS: FULL-TEXT LEAN AUTONOMOUS CAMPAIGN (V2)
echo =================================================================
echo   Campaign:    FULL_TEXT_LEAN
echo   Mode:        SINGLE / THUNDER
echo   Supervisor:  ACTIVE
echo   Python:      %PY_BIN%
echo   Stop cmd:    stop_campaign.cmd
echo =================================================================
echo.

"%PY_BIN%" "%ROOT_DIR%tools\campaign\supervisor.py" %*
exit /b %ERRORLEVEL%
