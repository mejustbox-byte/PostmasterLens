@echo off
rem PostmasterLens with visible console: self-test first (no Exchange needed), then the app. Errors are shown here.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0PostmasterLens.ps1" -SelfTest
echo.
pause
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0PostmasterLens.ps1"
pause
