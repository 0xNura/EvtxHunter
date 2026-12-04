@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating project-local virtual environment in .venv...
    python -m venv .venv
    if errorlevel 1 (
        echo Failed to create virtual environment. Ensure Python 3.10+ is on PATH.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo Failed to install dependencies from requirements.txt.
        pause
        exit /b 1
    )
)

call ".venv\Scripts\activate.bat"
python evtxhunter.py --help
echo.
echo EvtxHunter isolated environment active. Example: python evtxhunter.py Security.evtx
cmd /k
