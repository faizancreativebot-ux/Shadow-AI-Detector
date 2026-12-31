@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -STA -File "%~dp0src\desktop\Desktop.ps1"
if errorlevel 1 pause
