@echo off
rem Internal bridge: launch ONLY in a new cmd.exe /d /v:off /s /c process.
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
if "%~1"=="" goto :WURA_RUN
if /I "%~1"=="--preflight-only" goto :WURA_PREFLIGHT
if /I "%~1"=="--observe-uac-exit" goto :WURA_OBSERVE_UAC
exit 2
:WURA_RUN
call "%~dp0..\payload\WURA_Standalone_RC15.bat"
set "WURA_BRIDGE_RC=%ERRORLEVEL%"
exit %WURA_BRIDGE_RC%
:WURA_PREFLIGHT
call "%~dp0..\payload\WURA_Standalone_RC15.bat" --preflight-only
set "WURA_BRIDGE_RC=%ERRORLEVEL%"
exit %WURA_BRIDGE_RC%
:WURA_OBSERVE_UAC
call "%~dp0..\payload\WURA_Standalone_RC15.bat" --observe-uac-exit
set "WURA_BRIDGE_RC=%ERRORLEVEL%"
exit %WURA_BRIDGE_RC%
