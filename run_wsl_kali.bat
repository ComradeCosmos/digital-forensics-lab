@echo off
echo ========================================================
echo   Digital Forensics Lab - WSL Kali Linux Runner
echo   Environment configured by: Subham Biswas
echo ========================================================
echo.
echo Launching Kali Linux WSL in digital-forensics-lab workspace...
cd /d "%~dp0"
wsl -d kali-linux -e bash
