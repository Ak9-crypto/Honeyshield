@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found. Run setup_windows.bat first.
    exit /b 1
)

".venv\Scripts\python.exe" -m pytest -q
set RESULT=%ERRORLEVEL%
endlocal & exit /b %RESULT%
