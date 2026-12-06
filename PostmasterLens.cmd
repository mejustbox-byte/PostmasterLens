@echo off
rem PostmasterLens: start without console window. For troubleshooting use PostmasterLens-debug.cmd
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0PostmasterLens.ps1"
