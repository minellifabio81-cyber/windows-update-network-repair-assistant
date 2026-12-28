@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS%" (
  echo Windows PowerShell 5.1 non disponibile.
  pause
  exit /b 2
)
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Collaudo_Certificazione.ps1"
set "RC=%ERRORLEVEL%"
echo.
echo Codice finale: %RC%
echo Inviare il rapporto WURA_RC15_2_Report_*.txt nella cartella estratta.
pause
exit /b %RC%
