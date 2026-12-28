@echo off
setlocal EnableExtensions DisableDelayedExpansion
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 (
  echo Avviare questo file come amministratore, solo dopo la validazione del rapporto.
  pause
  exit /b 2
)
echo SOLO VM Windows 10 x64 con snapshot, dopo la prevalidazione PASS.
choice /C SN /N /M "Rapporto verificato e autorizzazione al test SCM? [S/N]: "
if not "%ERRORLEVEL%"=="1" exit /b 2
call "%~dp0WURA_Standalone_RC15.bat" --test-scm
set "RC=%ERRORLEVEL%"
echo Codice finale prova SCM: %RC%
pause
exit /b %RC%
