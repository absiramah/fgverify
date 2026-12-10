@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title fgverify - install

echo ============================================================
echo   fgverify - one-time installation
echo ============================================================
echo.

rem --- find Python 3.10 or newer ------------------------------------------
set "PY="
where py >nul 2>&1 && (py -3 -c "import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1 && set "PY=py -3")
if not defined PY (
    where python >nul 2>&1 && (python -c "import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1 && set "PY=python")
)
if not defined PY (
    echo [ERROR] Python 3.10 or newer was not found.
    echo         Install it from https://www.python.org/downloads/
    echo         and tick "Add python.exe to PATH" during setup, then run install.bat again.
    echo.
    pause
    exit /b 1
)
for /f "delims=" %%v in ('%PY% -c "import sys; print(sys.version.split()[0])"') do echo Python %%v found.

rem --- virtual environment ------------------------------------------------
if not exist ".venv\Scripts\python.exe" (
    echo Creating the virtual environment in .venv ...
    %PY% -m venv .venv
    if errorlevel 1 ( echo [ERROR] could not create .venv & pause & exit /b 1 )
)

echo Installing fgverify and its libraries (numpy, scipy, matplotlib, pytest) ...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install -e ".[test,arabic]"
if errorlevel 1 ( echo [ERROR] installation failed - check the internet connection & pause & exit /b 1 )

echo.
echo Running the self-tests ...
".venv\Scripts\python.exe" -m pytest -q
if errorlevel 1 (
    echo [WARNING] some tests failed - do not use the results until this is fixed.
) else (
    echo.
    echo ============================================================
    echo   Installation complete.
echo   Graphical interface: start_gui.bat     Text menu: run.bat
    echo ============================================================
)
echo.
pause
