@echo off
setlocal
if not exist "%~dp0.venv\Scripts\pythonw.exe" (
    echo Run setup.ps1 first.
    pause
    exit /b 1
)
start "" "%~dp0.venv\Scripts\pythonw.exe" -B -X utf8 "%~dp0vpn-manager.pyw"
