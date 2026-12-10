@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title fgverify - graphical interface
set "PYTHONUTF8=1"
if not exist ".venv\Scripts\python.exe" (
    echo fgverify is not installed yet. Running install.bat first ...
    call install.bat
    if not exist ".venv\Scripts\python.exe" exit /b 1
)
echo Starting the fgverify interface. Your browser will open at http://127.0.0.1:8765/
echo Keep this window open while you work. Close it (or press Ctrl+C) to stop.
echo.
".venv\Scripts\python.exe" -m fgverify gui --workspace workspace
if errorlevel 1 pause
