@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating project-local virtual environment in .venv...
    python -m venv .venv
    if errorlevel 1 (
        echo Failed to create virtual environment.
        exit /b 1
    )
)

call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install pyinstaller
if errorlevel 1 (
    echo Failed to install build dependencies.
    exit /b 1
)

pyinstaller --noconfirm --onefile --name evtxhunter --add-data "rules;rules" evtxhunter.py
if errorlevel 1 (
    echo PyInstaller build failed.
    exit /b 1
)

echo Build complete: dist\evtxhunter.exe
