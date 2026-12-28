@echo off
setlocal EnableExtensions DisableDelayedExpansion
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0engineering\Invoke-WinsockTransportReadOnly.ps1"
set "RC=%ERRORLEVEL%"
echo Exit code: %RC%
pause
exit /b %RC%
