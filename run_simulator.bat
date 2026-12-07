@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found. Run setup_windows.bat first.
    exit /b 1
)

".venv\Scripts\python.exe" tools\simulate_attacks.py
set RESULT=%ERRORLEVEL%
endlocal & exit /b %RESULT%
