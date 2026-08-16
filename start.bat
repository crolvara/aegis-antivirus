@echo off
rem Start Aegis Antivirus (no console window).
cd /d "%~dp0"
start "" ".venv\Scripts\pythonw.exe" -m aegis
