@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "WURA_TEST_ALL=NO"
set "WURA_TEST_PROTECTED=NO"
set "WURA_TEST_SCM=NO"
set "WURA_PREFLIGHT_ONLY=NO"
set "WURA_OBSERVE_UAC_EXIT=NO"
if /I "%~1"=="--observe-uac-exit" set "WURA_OBSERVE_UAC_EXIT=YES"
if /I "%~1"=="--preflight-only" set "WURA_PREFLIGHT_ONLY=YES"
if /I "%~1"=="--test-scm" set "WURA_TEST_SCM=YES"
if /I "%~1"=="--test-protected" set "WURA_TEST_PROTECTED=YES"
if /I "%~1"=="--test-all" (set "WURA_TEST_ALL=YES"& goto :DISM_PROTOCOL_SELFTEST)
if /I "%~1"=="--test-dism" goto :DISM_PROTOCOL_SELFTEST
title Windows Update Repair Assistant v0.3.11 Standalone-RC15.2-dev6
color 0B
rem v0.3.11 Standalone-RC15.2-dev6 - Hardening reset, workspace ACL, journal; --test-all (standalone pre-fusione).
rem          ScanHealth: RC + schema + RestartNeeded obbligatori.
rem          Post-RestoreHealth: reboot/ScanHealth + blocco su esiti dubbi.
rem          SFC: un solo passaggio; parser CBS distingue tentativi e riparazioni confermate.
rem          I tentativi di riparazione senza conferma producono UNKNOWN.
rem          Emissione campi indipendenti STATUS/SOURCE/SR_COUNT/MARK_VALID/ROTATED.
rem          Controllo protocollo fail-closed; SFC live, solo nuove righe [SR].
rem          Mantiene reboot classifier v0.3.6, reset conservativo parziale e fix precedenti.

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "SELF=%~f0"
rem Host preflight is required on both sides of UAC, before creating a session.
if defined PROCESSOR_ARCHITEW6432 (
    echo [BLOCCATO] Usare CMD nativo a 64 bit, non WOW64.
    pause
    exit /b 1
)
if not exist "%PS%" (
    echo [BLOCCATO] Windows PowerShell 5.1 non disponibile.
    pause
    exit /b 1
)
set "PATH=%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem;%SystemRoot%\System32\WindowsPowerShell\v1.0"
set "NoDefaultCurrentDirectoryInExePath=1"
cd /d "%SystemRoot%\System32" || exit /b 1
"%PS%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';function Test-WuraHost($Platform,$Edition,$PsMajor,$PsMinor,$Os64,$Process64,$Product,$OsMajor,$Build,$Architectures){if($Platform -cne 'Win32NT' -or $Edition -cne 'Desktop' -or $PsMajor -ne 5 -or $PsMinor -ne 1 -or $Os64 -ne $true -or $Process64 -ne $true){throw 'Windows PowerShell 5.1 x64 required'};if($Product -cne 'Client' -or $OsMajor -ne 10){throw 'Windows client 10/11 required'};if($Build -isnot [string] -or $Build -cnotmatch '^[1-9][0-9]{4}$'){throw 'Unknown Windows build'};$n=[int]$Build;if(($n -lt 19041 -or $n -gt 19045) -and ($n -lt 22000 -or $n -gt 99999)){throw 'Build outside supported candidate range'};if(@($Architectures).Count -lt 1){throw 'Native processor architecture unavailable'};foreach($a in @($Architectures)){if($null -eq $a -or $a -ne 9){throw 'Native AMD64 required'}};return $n};function Test-WuraPathText([string]$Path){if($Path -cnotmatch '^[A-Za-z]:\\[^:]*$' -or $Path -match '[\x00-\x1f\x25\x21&|<>^\x22()]' -or -not $Path.EndsWith('.bat',[StringComparison]::OrdinalIgnoreCase)){throw 'Use a local BAT path without CMD metacharacters'}};try{if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'Windows PowerShell 5.1 x64 required'};Test-WuraPathText $env:SELF;$file=[IO.FileInfo]::new($env:SELF);if(-not $file.Exists -or ([IO.DriveInfo]::new($file.Directory.Root.FullName)).DriveType -ne [IO.DriveType]::Fixed){throw 'Local fixed drive required'};if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'BAT reparse point'};$dir=$file.Directory;while($null -ne $dir){if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse ancestor'};$dir=$dir.Parent};$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64);try{$key=$base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion');if($null -eq $key){throw 'Windows version registry unavailable'};try{$product=$key.GetValue('InstallationType');$major=$key.GetValue('CurrentMajorVersionNumber');$build=$key.GetValue('CurrentBuildNumber')}finally{$key.Dispose()}}finally{$base.Dispose()};$env:PSModulePath=Join-Path $PSHOME 'Modules';Import-Module (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1') -ErrorAction Stop;$processors=@(CimCmdlets\Get-CimInstance -ClassName Win32_Processor -Namespace root/cimv2 -OperationTimeoutSec 5 -ErrorAction Stop);$arch=@($processors|ForEach-Object{$_.Architecture});$n=Test-WuraHost ([string][Environment]::OSVersion.Platform) $PSVersionTable.PSEdition $PSVersionTable.PSVersion.Major $PSVersionTable.PSVersion.Minor ([Environment]::Is64BitOperatingSystem) ([Environment]::Is64BitProcess) $product $major $build $arch;Write-Host ('[HOST] Preflight OK: build '+$n+' / AMD64 client');exit $n}catch{Write-Host ('[BLOCCATO] '+$_.Exception.Message);exit 2}"
set "WURA_BUILD_VERIFIED=%ERRORLEVEL%"
set "WURA_HOST_FAMILY="
if %WURA_BUILD_VERIFIED% GEQ 19041 if %WURA_BUILD_VERIFIED% LEQ 19045 set "WURA_HOST_FAMILY=Windows 10"
if %WURA_BUILD_VERIFIED% GEQ 22000 if %WURA_BUILD_VERIFIED% LEQ 99999 set "WURA_HOST_FAMILY=Windows 11"
if not defined WURA_HOST_FAMILY (
    echo [BLOCCATO] Sistema o percorso non verificabile. Nessuna riparazione avviata.
    pause
    exit /b 1
)
if /I "%WURA_PREFLIGHT_ONLY%"=="YES" (
    echo [HOST] READ_ONLY_PREFLIGHT_PASS. No UAC or session created.
    exit /b 0
)
setlocal EnableDelayedExpansion
set "RP_SESSION_VERIFIED=NO"
set "RP_SESSION_ID="
set "RP_SESSION_DESC="
set "RP_CONTEXT="
set "WURA_RECOVERY_REQUIRED=NO"
set "RESETSTAMP="
set "ORIG_BITS_RUNNING=UNKNOWN"
set "ORIG_WUA_RUNNING=UNKNOWN"
set "ORIG_CRYPT_RUNNING=UNKNOWN"
set "BITS_WAS_RUNNING=UNKNOWN"
set "WUA_WAS_RUNNING=UNKNOWN"

"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto :WURA_UAC_REQUEST
goto :WURA_UAC_ELEVATED

:WURA_UAC_REQUEST
if /I "!WURA_TEST_PROTECTED!"=="YES" exit /b 2
if /I "!WURA_TEST_SCM!"=="YES" exit /b 2
echo Richiesta privilegi di Amministratore...
if not exist "%PS%" goto :WURA_UAC_FAILED
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';function Get-WuraUacResult([Exception]$Failure){for($i=0;$null -ne $Failure -and $i -lt 16;$i++) {if($Failure -is [ComponentModel.Win32Exception] -and $Failure.NativeErrorCode -eq 1223){return 1223};if($Failure.HResult -eq -2147023673){return 1223};$Failure=$Failure.InnerException};return 1};try{$env:PSModulePath=Join-Path $PSHOME 'Modules';$sys=[Environment]::GetFolderPath('System');$q=[char]34;$launchArgs='/d /v:off /s /c '+$q+$q+$env:SELF+$q+$q;$si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=Join-Path $sys 'cmd.exe';$si.Arguments=$launchArgs;$si.WorkingDirectory=$sys;$si.UseShellExecute=$true;$si.Verb='runas';$child=[Diagnostics.Process]::Start($si);if($null -eq $child){throw 'No elevated process returned'}}catch{$failure=$_.Exception;$rc=Get-WuraUacResult $failure;for($i=0;$null -ne $failure -and $i -lt 16;$i++){$native='NA';if($failure -is [ComponentModel.Win32Exception]){$native=[string]$failure.NativeErrorCode};Write-Host ('[UAC_NATIVE_ERROR] Type='+$failure.GetType().FullName+' HResult='+$failure.HResult+' NativeErrorCode='+$native);$failure=$failure.InnerException};exit $rc};try{if($env:WURA_OBSERVE_UAC_EXIT -ceq 'YES'){$child.WaitForExit();$childRc=$child.ExitCode;Write-Host ('[UAC_CHILD_EXIT] ExitCode='+$childRc);if($childRc -ne 0){exit 1}}}catch{Write-Host '[UAC_CHILD_EXIT] UNAVAILABLE';exit 1}finally{$child.Dispose()};exit 0"
set "WURA_UAC_RC=!ERRORLEVEL!"
if "!WURA_UAC_RC!"=="1223" goto :WURA_UAC_CANCELLED
if not "!WURA_UAC_RC!"=="0" goto :WURA_UAC_FAILED
echo [UAC] LAUNCH_REQUEST_ACCEPTED
exit /b 0

:WURA_UAC_CANCELLED
echo [UAC] CANCELLED Win32=1223
echo Elevazione annullata dall'utente. Nessuna sessione elevata avviata.
exit /b 1223

:WURA_UAC_FAILED
echo [ERRORE] Elevazione UAC non riuscita.
echo [UAC] FAILED
echo Avvia manualmente questo BAT con "Esegui come amministratore".
exit /b 1

:WURA_UAC_ELEVATED

rem Bootstrap only after UAC; no privileged data in user TEMP or legacy root.
if defined PROCESSOR_ARCHITEW6432 (
    echo [BLOCCATO] Avvia il BAT con CMD nativo a 64 bit, non con CMD WOW64.
    pause
    exit /b 1
)
set "PATH=%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem;%SystemRoot%\System32\WindowsPowerShell\v1.0"
set "NoDefaultCurrentDirectoryInExePath=1"
cd /d "%SystemRoot%\System32" || exit /b 1
set "WURA_SECURE_ROOT=%ProgramData%\WindowsUpdateRepairAssistant.Secure"
set "WURA_SESSION_ID=%RANDOM%_%RANDOM%_%RANDOM%_%RANDOM%"
set "APPDIR=%WURA_SECURE_ROOT%\Session_%WURA_SESSION_ID%"
set "LOGDIR=%APPDIR%\Logs"
set "BACKUPDIR=%APPDIR%\Backups"
set "WURA_WORKDIR=%APPDIR%\Work"
set "WURA_ACTIVE=%WURA_SECURE_ROOT%\Active.session"
set "WURA_RECOVER_STALE=NO"
call :InitSecureWorkspace
set "WURA_INIT_RC=!ERRORLEVEL!"
if "!WURA_INIT_RC!"=="42" (
    if /I "!WURA_TEST_PROTECTED!"=="YES" exit /b 2
    echo [INFO] Sessione precedente candidata al recupero controllato.
    echo Il journal non certifica le altre operazioni. Archiviare solo se non vi sono riparazioni interrotte.
    choice /C SN /N /M "Archiviare il blocco precedente, mantenendo log e backup? [S/N]: "
    if "!ERRORLEVEL!"=="1" (
        set "WURA_RECOVER_STALE=YES"
        call :InitSecureWorkspace
        set "WURA_INIT_RC=!ERRORLEVEL!"
    )
)
if not "!WURA_INIT_RC!"=="0" (
    if /I "!WURA_TEST_PROTECTED!"=="YES" exit /b 2
    echo [BLOCCATO] Area protetta non disponibile o sessione precedente ancora aperta.
    echo Nessuna riparazione avviata. Non eliminare Active.session senza esaminare il journal.
    echo Area: !WURA_SECURE_ROOT!
    call :CacheIdentityAction REPORT
    pause
    exit /b 1
)
set "STAMP="
call :MakeTimestamp STAMP
set "LOG=%LOGDIR%\WURA_!STAMP!.log"
set "MUTATION_JOURNAL=%LOGDIR%\MutationJournal.txt"
set "STATEFILE=%WURA_WORKDIR%\State.tmp"
set "HISTORYFILE=%WURA_WORKDIR%\History.tmp"
set "REBOOTDETAILFILE=%WURA_WORKDIR%\RebootDetails.tmp"
set "WORKFILE=%WURA_WORKDIR%\Work.tmp"
>"%LOG%" echo [STARTUP] Protected session !WURA_SESSION_ID! || exit /b 1
call :WriteMutationIntent SESSION OPEN
if errorlevel 1 exit /b 1
if /I "!WURA_TEST_PROTECTED!"=="YES" goto :PROTECTED_SELFTEST
if /I "!WURA_TEST_SCM!"=="YES" goto :SCM_SELFTEST

set "DISPLAYVERSION="
set "BUILD=!WURA_BUILD_VERIFIED!"
set "EDITIONID="
set "BUILDNUM=!WURA_BUILD_VERIFIED!"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v DisplayVersion 2^>nul ^| find /i "DisplayVersion"') do set "DISPLAYVERSION=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v EditionID 2^>nul ^| find /i "EditionID"') do set "EDITIONID=%%B"
if not defined DISPLAYVERSION set "DISPLAYVERSION=UNKNOWN"
if not defined EDITIONID set "EDITIONID=UNKNOWN"
set "WINFAMILY=!WURA_HOST_FAMILY!"
set "EDITION_LABEL=!EDITIONID!"
if /I "!EDITIONID!"=="Professional" set "EDITION_LABEL=Pro"
if /I "!EDITIONID!"=="Core" set "EDITION_LABEL=Home"
set "DISPLAYVERSION_RAW=!DISPLAYVERSION!"
if "!BUILD!"=="19045" if /I not "!DISPLAYVERSION!"=="22H2" (
    set "DISPLAYVERSION=22H2"
    call :Log "[OS VERSION] Build 19045 corresponds to 22H2; registry DisplayVersion inconsistent. Registry unchanged."
    echo [INFO] Build 19045: Windows 10 22H2; valore registro discordante.
)
set "OS_DISPLAY=!WINFAMILY! !EDITION_LABEL! !DISPLAYVERSION! Build !BUILD!"

call :Log "Windows Update Repair Assistant v0.3.11 Standalone-RC15.2-dev6 - !OS_DISPLAY!"
call :Log "[OS VERSION] RawDisplayVersion=!DISPLAYVERSION_RAW! Build=!BUILD!."
goto :MENU

:MENU
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" (
    echo [BLOCCATO] Ripristino o stato non verificato. Consultare il journal.
    echo Sessione conservata: !APPDIR!
    pause
    goto :EXIT
)
call :WriteMutationIntent SESSION MENU_IDLE
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& goto :EXIT)
cls
echo ================================================================
echo            WINDOWS UPDATE REPAIR ASSISTANT v0.3.11 Standalone-RC15.2-dev6
echo ================================================================
echo.
echo Sistema: !OS_DISPLAY!
echo Log    : %LOG%
echo.
echo   [1] Analizza Windows Update ^(sola lettura^)
echo   [2] Ripara immagine e file di sistema ^(DISM + SFC^)
echo   [3] Reset componenti Windows Update ^(conservativo^)
echo   [4] Reset avanzato Microsoft ^(solo se gli altri falliscono^)
echo   [5] Strumenti Microsoft / opzioni di ripristino
echo   [6] Pulizia intelligente spazio
echo   [7] Esporta diagnostica Windows Update
echo   [8] Esci
echo   [9] Crea/verifica punto di ripristino per test
echo   [B] Inventario backup cache ^(sola lettura^)
echo   [R] Ripristina backup cache con identita verificata
echo.
choice /C 123456789BR /N /M "Seleziona [1-9,B,R]: "
if !ERRORLEVEL! LSS 1 goto :MENU
if !ERRORLEVEL! GTR 11 goto :MENU
set "WURA_MENU_SELECTION=!ERRORLEVEL!"
call :WriteMutationIntent SESSION MENU_BUSY
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& goto :EXIT)
if "!WURA_MENU_SELECTION!"=="11" goto :ROLLBACK_MANUAL
if "!WURA_MENU_SELECTION!"=="10" goto :BACKUP_INVENTORY
if "!WURA_MENU_SELECTION!"=="9" goto :RESTORE_POINT_MENU
if "!WURA_MENU_SELECTION!"=="8" goto :EXIT
if "!WURA_MENU_SELECTION!"=="7" goto :EXPORT_DIAGNOSTICS
if "!WURA_MENU_SELECTION!"=="6" goto :SMART_CLEANUP_MENU
if "!WURA_MENU_SELECTION!"=="5" goto :MICROSOFT_TOOLS
if "!WURA_MENU_SELECTION!"=="4" goto :ADVANCED_RESET
if "!WURA_MENU_SELECTION!"=="3" goto :STANDARD_RESET
if "!WURA_MENU_SELECTION!"=="2" goto :DISM_SFC
if "!WURA_MENU_SELECTION!"=="1" goto :ANALYZE

:BACKUP_INVENTORY
cls
echo ================================================================
echo         INVENTARIO BACKUP CACHE - SOLA LETTURA
echo ================================================================
echo Il nome WURA non dimostra la provenienza o integrita del backup.
echo I candidati per nome non sono una prova. Il menu [R] accetta solo record verificati.
echo Eliminazione automatica NON abilitata.
"%PS%" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';try{$roots=@(@{Parent=$env:SystemRoot;Name='SoftwareDistribution'},@{Parent=(Join-Path $env:SystemRoot 'System32');Name='catroot2'});$count=0;foreach($r in $roots){$p=Get-Item -LiteralPath $r.Parent -Force -ErrorAction Stop;while($null -ne $p){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Parent reparse'};$p=$p.Parent};$pat='^'+[regex]::Escape($r.Name)+'\.WURA_[0-9]{8}_[0-9]{6}_[0-9]{1,5}$';foreach($d in @(Get-ChildItem -LiteralPath $r.Parent -Directory -Force -ErrorAction Stop)){if($d.Name -notmatch $pat){continue};$count++;$state=if($d.Attributes -band [IO.FileAttributes]::ReparsePoint){'UNSAFE_REPARSE'}else{'CANDIDATE_NAME'};Write-Output ($d.FullName+' | '+$state+' | '+$d.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))}};Write-Output ('Candidati='+$count);exit 0}catch{Write-Output ('[BACKUP INVENTORY] '+$_.Exception.Message);exit 1}"
set "INVENTORY_RC=!ERRORLEVEL!"
set "CACHE_TAG=ALL"
call :CacheIdentityAction LIST
if errorlevel 1 set "INVENTORY_RC=1"
call :Log "[BACKUP INVENTORY] RC=!INVENTORY_RC! ReadOnly=YES."
if not "!INVENTORY_RC!"=="0" echo [AVVISO] Inventario incompleto.
pause
goto :MENU

:ROLLBACK_MANUAL
cls
echo ================================================================
echo          ROLLBACK CACHE - IDENTITA E JOURNAL VERIFICATI
echo ================================================================
echo Solo backup creati dal nuovo motore, con record protetto e File ID.
echo Il contenuto dei backup NON e' certificato; nessun file viene cancellato.
echo La cache corrente viene conservata separatamente prima del ripristino.
echo Un backup legacy, rinominato a mano o ambiguo non viene accettato.
echo catroot2 richiede l'arresto verificato di CryptSvc.
choice /C SCN /N /M "S=SoftwareDistribution, C=catroot2, N=Annulla: "
set "WURA_RB_CHOICE=!ERRORLEVEL!"
if not "!WURA_RB_CHOICE!"=="1" if not "!WURA_RB_CHOICE!"=="2" goto :MENU
set "CACHE_TAG=SD"
set "CACHE_ADVANCED=NO"
if "!WURA_RB_CHOICE!"=="2" (set "CACHE_TAG=CR"&set "CACHE_ADVANCED=YES")
call :MakeResetStamp
if errorlevel 1 goto :ROLLBACK_BLOCKED
call :CacheIdentityAction SELECT
if errorlevel 1 (echo [INFO] Nessun backup autorizzato o scelta annullata.& pause& goto :MENU)
echo Il ripristino puo' riportare la cronologia locale e lo stato delle cache a una data precedente.
choice /C SN /N /M "Ripristinare il backup selezionato? [S/N]: "
if not "!ERRORLEVEL!"=="1" (call :Log "[ROLLBACK] Status=CANCELLED BeforeChanges=YES."& goto :MENU)
call :GetRebootPending
if errorlevel 1 goto :ROLLBACK_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :ROLLBACK_BLOCKED
if /I not "!PENDING_FILE_RENAME!"=="NO" goto :ROLLBACK_BLOCKED
call :RequireRestorePoint "ROLLBACK_CACHE"
if errorlevel 1 goto :ROLLBACK_BLOCKED
call :GetRebootPending
if errorlevel 1 goto :ROLLBACK_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :ROLLBACK_BLOCKED
if /I not "!PENDING_FILE_RENAME!"=="NO" goto :ROLLBACK_BLOCKED
call :RefreshCacheClock
if errorlevel 1 goto :ROLLBACK_BLOCKED
if /I "!CACHE_ADVANCED!"=="YES" goto :ROLLBACK_CR_SINGLE
call :CaptureConservativeServiceStates
if errorlevel 1 goto :ROLLBACK_BLOCKED
call :StopConservativeServices
set "RB_STOP_RC=!ERRORLEVEL!"
set "RB_RC=1"
if "!RB_STOP_RC!"=="0" (
    call :CacheIdentityAction SWAP >"%WORKFILE%" 2>&1
    set "RB_RC=!ERRORLEVEL!"
    type "%WORKFILE%" >>"%LOG%"
    echo [INFO] Dettaglio delle verifiche servizi nel log.
    "%SystemRoot%\System32\findstr.exe" /V /L /X /C:"[SERVICE GATE] Required services stopped, registry clear, clock fresh" "%WORKFILE%"
    if errorlevel 2 type "%WORKFILE%"
)
if not "!RB_RC!"=="0" if not "!RB_RC!"=="1" set "WURA_RECOVERY_REQUIRED=YES"
call :RestoreConservativeServicesOriginal
set "RB_SERVICE_RC=!ERRORLEVEL!"
if not "!RB_SERVICE_RC!"=="0" set "WURA_RECOVERY_REQUIRED=YES"
set "RB_STATUS=BLOCKED"
if "!RB_STOP_RC!"=="0" if "!RB_RC!"=="0" set "RB_STATUS=SUCCESS"
if "!RB_STOP_RC!"=="0" if "!RB_RC!"=="1" set "RB_STATUS=FAILED_NO_NET_CHANGE"
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" set "RB_STATUS=INDETERMINATE"
call :Log "[ROLLBACK] Status=!RB_STATUS! Tag=!CACHE_TAG! Stamp=!RESETSTAMP! StopRC=!RB_STOP_RC! CacheRC=!RB_RC! RestoreRC=!RB_SERVICE_RC!."
echo Esito rollback: !RB_STATUS!.
if /I "!RB_STATUS!"=="SUCCESS" echo Cache precedente conservata con suffisso WURA_SAVED_!RESETSTAMP!.
if /I "!RB_STATUS!"=="SUCCESS" echo Riavvia Windows prima di riprovare Windows Update.
if /I "!RB_STATUS!"=="INDETERMINATE" echo Non ripetere l'operazione. Conservare journal, log e tutte le cache.
pause
goto :MENU

:ROLLBACK_CR_SINGLE
call :CacheIdentityAction CR_ROLLBACK >"%WORKFILE%" 2>&1
set "RB_SINGLE_RC=!ERRORLEVEL!"
type "%WORKFILE%" >>"%LOG%"
type "%WORKFILE%"
set "RB_STATUS=INDETERMINATE"
if "!RB_SINGLE_RC!"=="0" set "RB_STATUS=SUCCESS"
if "!RB_SINGLE_RC!"=="10" set "RB_STATUS=BLOCKED_NO_NET_CHANGE"
if /I "!RB_STATUS!"=="INDETERMINATE" set "WURA_RECOVERY_REQUIRED=YES"
call :Log "[ROLLBACK] Status=!RB_STATUS! Tag=CR Stamp=!RESETSTAMP! SingleProcessRC=!RB_SINGLE_RC!."
echo Esito rollback: !RB_STATUS!.
if /I "!RB_STATUS!"=="SUCCESS" echo Cache precedente conservata con suffisso WURA_SAVED_!RESETSTAMP!.
if /I "!RB_STATUS!"=="SUCCESS" echo Riavvia Windows prima di riprovare Windows Update.
if /I "!RB_STATUS!"=="INDETERMINATE" echo Non ripetere. Conservare journal e cache.
pause
goto :MENU

:ROLLBACK_BLOCKED
call :Log "[ROLLBACK] Status=BLOCKED PreconditionFailed."
echo [BLOCCATO] Condizioni di sicurezza non verificate. Nessun rollback avviato.
pause
goto :MENU

:RESTORE_POINT_MENU
cls
echo ================================================================
echo        PUNTO DI RIPRISTINO - PREPARAZIONE TEST
echo ================================================================
echo.
echo Protezione sistema deve essere gia' attiva sull'unita' Windows.
echo Il punto protegge configurazioni e file di sistema, NON e' una
echo immagine disco e NON garantisce il recupero di cache cancellate.
echo Windows puo' limitare la creazione a un punto ogni 24 ore.
echo.
call :RequireRestorePoint "MANUALE"
if errorlevel 1 (
    echo [NON VERIFICATO] Nessun punto autorizzato per questa sessione.
) else (
    echo [OK] Punto pronto per i test protetti della sessione corrente.
)
echo.
pause
goto :MENU

:ANALYZE
cls
echo ================================================================
echo               ANALISI WINDOWS UPDATE
echo ================================================================
echo.
echo Questa funzione non modifica Windows Update.
echo.
call :CollectState
set "ANALYZE_PROBE_RC=!ERRORLEVEL!"
call :ShowState
if not "!ANALYZE_PROBE_RC!"=="0" echo [AVVISO] Alcune sonde non sono riuscite: i campi UNKNOWN sono intenzionali.

echo.
echo ------------------------------------------------
echo COMPONENT STORE - CHECKHEALTH
echo ------------------------------------------------
echo Controllo rapido dello stato registrato del Component Store...
call :GetComponentHealthQuick
echo Stato Component Store: !COMP_HEALTH!
echo.

call :ShowRecommendation
echo.
echo Nessuna modifica e' stata eseguita.
echo.
pause
goto :MENU
:CollectState
set "STATE_COLLECTION=FAILED"
set "STATE_MISSING=UNKNOWN"
set "FREE_GB=UNKNOWN"
set "FREE_GB_INT=UNKNOWN"
set "ARCH_BITS=UNKNOWN"
set "REBOOT_PENDING=UNKNOWN"
set "REBOOT_SOURCE=UNKNOWN"
set "PENDING_FILE_RENAME=UNKNOWN"
set "PENDING_FILE_RENAME_CLASS=UNKNOWN"
set "PENDING_FILE_RENAME_COUNT=0"
set "NETWORK_STATUS=UNKNOWN"
set "DNS_OK=UNKNOWN"
set "DNS_DIAG=NOT_TESTED"
set "TCP_MS_OK=UNKNOWN"
set "TCP_WU_OK=UNKNOWN"
set "HTTP_MS_STATUS=NON CONCLUSIVO"
set "WUA_STATE=UNKNOWN"
set "WUA_START=UNKNOWN"
set "BITS_STATE=UNKNOWN"
set "BITS_START=UNKNOWN"
set "CRYPT_STATE=UNKNOWN"
set "CRYPT_START=UNKNOWN"
set "USO_STATE=UNKNOWN"
set "USO_START=UNKNOWN"
set "MEDIC_STATE=UNKNOWN"
set "MEDIC_START=UNKNOWN"
set "TI_STATE=UNKNOWN"
set "TI_START=UNKNOWN"
set "TIME_STATE=UNKNOWN"
set "TIME_START=UNKNOWN"
set "WU_POLICY_PRESENT=UNKNOWN"
set "TARGET_POLICY=UNKNOWN"
set "TARGET_VERSION=NONE"
set "TARGET_PRODUCT=NONE"
set "WSUS_POLICY=UNKNOWN"
set "WSUS_SERVER=NONE"
set "WU_FAIL_COUNT=UNKNOWN"
set "WU_HISTORY_STATE=UNKNOWN"
set "WU_EVENT_ERRORS_7D=UNKNOWN"
del /q "%STATEFILE%" "%HISTORYFILE%" >nul 2>&1

if not exist "%PS%" (
    call :Log "[ANALYZE] PowerShell non disponibile."
    exit /b 1
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue';$l=New-Object 'System.Collections.Generic.List[string]';$drv=$env:SystemDrive.TrimEnd(':');try{$v=Get-Volume -DriveLetter $drv -ErrorAction Stop;$fg=[math]::Round($v.SizeRemaining/1GB,1);[void]$l.Add('FREE_GB='+$fg.ToString([Globalization.CultureInfo]::InvariantCulture));[void]$l.Add('FREE_GB_INT='+[math]::Floor($v.SizeRemaining/1GB))}catch{};if([Environment]::Is64BitOperatingSystem){[void]$l.Add('ARCH_BITS=64')}else{[void]$l.Add('ARCH_BITS=32')};[void]$l.Add('REBOOT_PENDING=UNKNOWN');$dns='INCONCLUSIVE';$dnsDiag='NO_ADDRESS';for($dnsTry=1;$dnsTry -le 2;$dnsTry++){try{$dnsRec=@(Resolve-DnsName -Name 'download.windowsupdate.com' -ErrorAction Stop);$ipRec=@($dnsRec|Where-Object{($_.Type -eq 'A' -or $_.Type -eq 'AAAA') -and $_.IPAddress});if($ipRec.Count -gt 0){$dns='YES';$dnsDiag='OK';break}else{$dnsDiag='NO_ADDRESS'}}catch{$dnsDiag=$_.Exception.GetType().Name};if($dnsTry -lt 2){Start-Sleep -Milliseconds 250}};[void]$l.Add('DNS_OK='+$dns);[void]$l.Add('DNS_DIAG='+$dnsDiag);try{$tcp1=Test-NetConnection 'www.microsoft.com' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop;$t1=if($tcp1){'YES'}else{'NO'}}catch{$t1='UNKNOWN'};[void]$l.Add('TCP_MS_OK='+$t1);try{$tcp2=Test-NetConnection 'download.windowsupdate.com' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop;$t2=if($tcp2){'YES'}else{'NO'}}catch{$t2='UNKNOWN'};[void]$l.Add('TCP_WU_OK='+$t2);$ns=if(($dns -eq 'YES') -and ($t1 -eq 'YES') -and ($t2 -eq 'YES')){'OK'}elseif(($dns -eq 'INCONCLUSIVE') -and ($t1 -eq 'YES') -and ($t2 -eq 'YES')){'PARZIALE'}else{'ATTENZIONE'};[void]$l.Add('NETWORK_STATUS='+$ns);try{$wr=Invoke-WebRequest -UseBasicParsing -Uri 'https://www.microsoft.com/' -Method Get -TimeoutSec 8 -ErrorAction Stop;if($wr.StatusCode -ge 200 -and $wr.StatusCode -lt 400){$hs='OK'}else{$hs='NON CONCLUSIVO'}}catch{$hs='NON CONCLUSIVO'};[void]$l.Add('HTTP_MS_STATUS='+$hs);foreach($p in @(@('wuauserv','WUA'),@('BITS','BITS'),@('CryptSvc','CRYPT'),@('UsoSvc','USO'),@('WaaSMedicSvc','MEDIC'),@('TrustedInstaller','TI'),@('W32Time','TIME'))){$svc=Get-CimInstance Win32_Service -Filter ('Name='''+$p[0]+'''') -ErrorAction SilentlyContinue;if($svc){[void]$l.Add($p[1]+'_STATE='+$svc.State);[void]$l.Add($p[1]+'_START='+$svc.StartMode)}};$pol='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate';$pobj=$null;if(Test-Path $pol){[void]$l.Add('WU_POLICY_PRESENT=YES');$pobj=Get-ItemProperty $pol -ErrorAction Stop}else{[void]$l.Add('WU_POLICY_PRESENT=NO')};if($null -ne $pobj -and $pobj.TargetReleaseVersion -eq 1){[void]$l.Add('TARGET_POLICY=YES');if($pobj.TargetReleaseVersionInfo){[void]$l.Add('TARGET_VERSION='+[string]$pobj.TargetReleaseVersionInfo)};if($pobj.ProductVersion){[void]$l.Add('TARGET_PRODUCT='+[string]$pobj.ProductVersion)}}else{[void]$l.Add('TARGET_POLICY=NO')};$au='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU';$aobj=$null;if(Test-Path $au -ErrorAction Stop){$aobj=Get-ItemProperty $au -ErrorAction Stop};$wsus=$false;if($null -ne $aobj -and $aobj.UseWUServer -eq 1){$wsus=$true;if($null -ne $pobj -and $pobj.WUServer){[void]$l.Add('WSUS_SERVER='+[string]$pobj.WUServer)}};$wt=if($wsus){'YES'}else{'NO'};[void]$l.Add('WSUS_POLICY='+$wt);try{$us=New-Object -ComObject Microsoft.Update.Session;$srch=$us.CreateUpdateSearcher();$total=$srch.GetTotalHistoryCount();$o=New-Object 'System.Collections.Generic.List[string]';[void]$o.Add('Ultimi aggiornamenti non riusciti/annullati (max 10):');if($total -le 0){[void]$l.Add('WU_FAIL_COUNT=0');[void]$l.Add('WU_HISTORY_STATE=EMPTY');[void]$o.Add('Cronologia locale Windows Update vuota. Puo'' accadere dopo un reset di SoftwareDistribution; gli aggiornamenti installati non vengono disinstallati.')}else{[void]$l.Add('WU_HISTORY_STATE=AVAILABLE');$take=[Math]::Min(20,$total);$h=$srch.QueryHistory(0,$take);$f=@($h|Where-Object{$_.ResultCode -in 4,5});[void]$l.Add('WU_FAIL_COUNT='+$f.Count);$i=0;foreach($e in $f){if($i -ge 10){break};$code=('0x{0:X8}' -f ([int32]$e.HResult));[void]$o.Add(('{0} | {1} | {2}' -f $e.Date,$code,$e.Title));$i++};if($f.Count -eq 0){[void]$o.Add('Nessun errore negli eventi di cronologia esaminati.')}};$o|Out-File -FilePath $env:HISTORYFILE -Encoding OEM}catch{[void]$l.Add('WU_FAIL_COUNT=UNKNOWN');[void]$l.Add('WU_HISTORY_STATE=UNAVAILABLE');'Cronologia Windows Update non disponibile.'|Out-File -FilePath $env:HISTORYFILE -Encoding OEM};try{Get-WinEvent -ListLog 'Microsoft-Windows-WindowsUpdateClient/Operational' -ErrorAction Stop|Out-Null;$ev=@();try{$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational';Level=2;StartTime=(Get-Date).AddDays(-7)} -ErrorAction Stop)}catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*'){throw}};[void]$l.Add('WU_EVENT_ERRORS_7D='+$ev.Count)}catch{[void]$l.Add('WU_EVENT_ERRORS_7D=UNKNOWN')};[IO.File]::WriteAllLines($env:STATEFILE,$l.ToArray(),[Text.Encoding]::ASCII)" >nul 2>&1
set "STATE_PROBE_RC=!ERRORLEVEL!"
if not "!STATE_PROBE_RC!"=="0" call :Log "[ANALYZE] Sonda PowerShell fallita RC=!STATE_PROBE_RC!."

if exist "%STATEFILE%" (
    for /f "usebackq tokens=1,* delims==" %%A in ("%STATEFILE%") do (
        if /I "%%A"=="FREE_GB" set "FREE_GB=%%B"
        if /I "%%A"=="FREE_GB_INT" set "FREE_GB_INT=%%B"
        if /I "%%A"=="ARCH_BITS" set "ARCH_BITS=%%B"
        if /I "%%A"=="REBOOT_PENDING" set "REBOOT_PENDING=%%B"
        if /I "%%A"=="NETWORK_STATUS" set "NETWORK_STATUS=%%B"
        if /I "%%A"=="DNS_OK" set "DNS_OK=%%B"
        if /I "%%A"=="DNS_DIAG" set "DNS_DIAG=%%B"
        if /I "%%A"=="TCP_MS_OK" set "TCP_MS_OK=%%B"
        if /I "%%A"=="TCP_WU_OK" set "TCP_WU_OK=%%B"
        if /I "%%A"=="HTTP_MS_STATUS" set "HTTP_MS_STATUS=%%B"
        if /I "%%A"=="WUA_STATE" set "WUA_STATE=%%B"
        if /I "%%A"=="WUA_START" set "WUA_START=%%B"
        if /I "%%A"=="BITS_STATE" set "BITS_STATE=%%B"
        if /I "%%A"=="BITS_START" set "BITS_START=%%B"
        if /I "%%A"=="CRYPT_STATE" set "CRYPT_STATE=%%B"
        if /I "%%A"=="CRYPT_START" set "CRYPT_START=%%B"
        if /I "%%A"=="USO_STATE" set "USO_STATE=%%B"
        if /I "%%A"=="USO_START" set "USO_START=%%B"
        if /I "%%A"=="MEDIC_STATE" set "MEDIC_STATE=%%B"
        if /I "%%A"=="MEDIC_START" set "MEDIC_START=%%B"
        if /I "%%A"=="TI_STATE" set "TI_STATE=%%B"
        if /I "%%A"=="TI_START" set "TI_START=%%B"
        if /I "%%A"=="TIME_STATE" set "TIME_STATE=%%B"
        if /I "%%A"=="TIME_START" set "TIME_START=%%B"
        if /I "%%A"=="WU_POLICY_PRESENT" set "WU_POLICY_PRESENT=%%B"
        if /I "%%A"=="TARGET_POLICY" set "TARGET_POLICY=%%B"
        if /I "%%A"=="TARGET_VERSION" set "TARGET_VERSION=%%B"
        if /I "%%A"=="TARGET_PRODUCT" set "TARGET_PRODUCT=%%B"
        if /I "%%A"=="WSUS_POLICY" set "WSUS_POLICY=%%B"
        if /I "%%A"=="WSUS_SERVER" set "WSUS_SERVER=%%B"
        if /I "%%A"=="WU_FAIL_COUNT" set "WU_FAIL_COUNT=%%B"
        if /I "%%A"=="WU_HISTORY_STATE" set "WU_HISTORY_STATE=%%B"
        if /I "%%A"=="WU_EVENT_ERRORS_7D" set "WU_EVENT_ERRORS_7D=%%B"
    )
)
call :GetRebootPending
set "REBOOT_PROBE_RC=!ERRORLEVEL!"
set "REBOOT_PENDING=!PENDING_REBOOT!"
set "REBOOT_SOURCE=!PENDING_REBOOT_SOURCE!"
set "STATE_COLLECTION=FAILED"
if not exist "%STATEFILE%" exit /b 1
if not "!STATE_PROBE_RC!"=="0" exit /b 1
set "STATE_COLLECTION=COMPLETE"
set "STATE_MISSING=0"
for %%K in (FREE_GB FREE_GB_INT ARCH_BITS REBOOT_PENDING PENDING_FILE_RENAME DNS_OK TCP_MS_OK TCP_WU_OK WUA_STATE WUA_START BITS_STATE BITS_START CRYPT_STATE CRYPT_START USO_STATE USO_START MEDIC_STATE MEDIC_START TI_STATE TI_START TIME_STATE TIME_START WU_POLICY_PRESENT TARGET_POLICY WSUS_POLICY WU_FAIL_COUNT WU_HISTORY_STATE WU_EVENT_ERRORS_7D) do if /I "!%%K!"=="UNKNOWN" set /a STATE_MISSING+=1
if /I "!DNS_OK!"=="INCONCLUSIVE" set /a STATE_MISSING+=1
if /I "!HTTP_MS_STATUS!"=="NON CONCLUSIVO" set /a STATE_MISSING+=1
if /I "!WU_HISTORY_STATE!"=="UNAVAILABLE" set /a STATE_MISSING+=1
if not "!REBOOT_PROBE_RC!"=="0" set /a STATE_MISSING+=1
if not "!STATE_MISSING!"=="0" (
    set "STATE_COLLECTION=PARTIAL"
    call :Log "[ANALYZE] Collection=PARTIAL UnavailableIndicators=!STATE_MISSING!."
    exit /b 2
)
exit /b 0

:ShowState
echo ------------------------------------------------
echo SISTEMA
echo ------------------------------------------------
echo Windows        : !OS_DISPLAY!
echo Architettura   : !ARCH_BITS!-bit
echo Unita sistema  : %SystemDrive%
echo Spazio libero          : !FREE_GB! GB
echo Riavvio sistema/servicing   : !REBOOT_PENDING!
echo Sorgente reboot        : !REBOOT_SOURCE!
echo File pending al reboot : !PENDING_FILE_RENAME! ^(!PENDING_FILE_RENAME_COUNT! voci, !PENDING_FILE_RENAME_CLASS!^)
echo.
echo ------------------------------------------------
echo CONNETTIVITA'
echo ------------------------------------------------
echo Stato rete Windows Update : !NETWORK_STATUS!
echo DNS Windows Update        : !DNS_OK!
echo Diagnostica DNS          : !DNS_DIAG!
echo TCP 443 Microsoft         : !TCP_MS_OK!
echo TCP 443 Windows Update    : !TCP_WU_OK!
echo Richiesta HTTPS web       : !HTTP_MS_STATUS! ^(informativa^)
echo.
echo Proxy WinHTTP:
netsh winhttp show proxy
echo.
echo ------------------------------------------------
echo SERVIZI
echo ------------------------------------------------
echo Windows Update      : !WUA_STATE! / !WUA_START!
echo BITS                : !BITS_STATE! / !BITS_START!
echo Cryptographic       : !CRYPT_STATE! / !CRYPT_START!
echo Update Orchestrator : !USO_STATE! / !USO_START!
echo Update Medic        : !MEDIC_STATE! / !MEDIC_START!
echo TrustedInstaller    : !TI_STATE! / !TI_START!
echo Windows Time        : !TIME_STATE! / !TIME_START!
echo.
if /I "!WU_POLICY_PRESENT!"=="YES" (
    echo Chiave criteri Windows Update    : PRESENTE
) else (
    echo Chiave criteri Windows Update    : ASSENTE
)

set "ACTIVE_POLICY_TEXT=NESSUNA"
if /I "!TARGET_POLICY!"=="YES" set "ACTIVE_POLICY_TEXT=TARGET FEATURE UPDATE"
if /I "!WSUS_POLICY!"=="YES" set "ACTIVE_POLICY_TEXT=WSUS"
if /I "!TARGET_POLICY!"=="YES" if /I "!WSUS_POLICY!"=="YES" set "ACTIVE_POLICY_TEXT=TARGET FEATURE UPDATE + WSUS"

echo Policy attive rilevate               : !ACTIVE_POLICY_TEXT!
echo Target Feature Update attivo         : !TARGET_POLICY!
echo Versione target                      : !TARGET_VERSION!
echo Prodotto target                      : !TARGET_PRODUCT!
echo Configurazione WSUS                  : !WSUS_POLICY!
if /I "!WSUS_POLICY!"=="YES" echo Server WSUS                         : !WSUS_SERVER!
echo Errori evento WU ultimi 7 giorni     : !WU_EVENT_ERRORS_7D!
echo Stato cronologia locale WU           : !WU_HISTORY_STATE!
echo Fallimenti negli ultimi 20 update    : !WU_FAIL_COUNT!
echo.
if exist "%HISTORYFILE%" type "%HISTORYFILE%"
echo.
echo ------------------------------------------------
echo CRITERI WINDOWS UPDATE
echo ------------------------------------------------
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /s 2>nul
if errorlevel 1 echo Nessun criterio Windows Update rilevato in HKLM\SOFTWARE\Policies.
>>"%LOG%" echo [STATO] Spazio=!FREE_GB!GB Reboot=!REBOOT_PENDING! Source=!REBOOT_SOURCE! PFRO=!PENDING_FILE_RENAME!/!PENDING_FILE_RENAME_CLASS!/!PENDING_FILE_RENAME_COUNT! Rete=!NETWORK_STATUS! DNS=!DNS_OK! DNS_DIAG=!DNS_DIAG! TCP_MS=!TCP_MS_OK! TCP_WU=!TCP_WU_OK! HTTP=!HTTP_MS_STATUS! Target=!TARGET_POLICY!/!TARGET_VERSION! WSUS=!WSUS_POLICY! Hist=!WU_HISTORY_STATE! Fail=!WU_FAIL_COUNT!
if exist "%HISTORYFILE%" type "%HISTORYFILE%" >>"%LOG%"
exit /b 0

:ShowRecommendation
echo ================================================================
echo                 SMART RECOMMENDATION
echo ================================================================
echo.
set "REC_COUNT=0"

if /I "!REBOOT_PENDING!"=="YES" (
    echo [PRIORITA' 1] Riavvio sistema/servicing richiesto.
    echo Sorgente: !REBOOT_SOURCE!
    echo Riavviare prima di DISM o reset dei componenti.
    echo.
    set /a REC_COUNT+=1
) else if /I "!REBOOT_PENDING!"=="UNKNOWN" (
    echo [PRIORITA' 1] Stato riavvio sistema/servicing non determinabile.
    echo Per sicurezza le operazioni sensibili restano bloccate.
    echo.
    set /a REC_COUNT+=1
)
if /I "!PENDING_FILE_RENAME!"=="YES" (
    if /I "!PENDING_FILE_RENAME_CLASS!"=="GENERIC" (
        echo [INFO RIAVVIO] !PENDING_FILE_RENAME_COUNT! voce/i file sono pianificate al prossimo avvio.
        echo Sono fuori dalle aree di sistema riconosciute e, da sole, NON
        echo vengono considerate un reboot sistema/servicing.
        echo Reset cache WU e pulizia Download richiedono comunque PFRO assente.
    ) else if /I "!PENDING_FILE_RENAME_CLASS!"=="SYSTEM" (
        echo [RIAVVIO - SISTEMA] Operazioni file pendenti interessano aree di sistema.
        echo Il toolkit le tratta come condizione bloccante per prudenza.
        echo Un percorso in Windows o SystemTemp non prova da solo un problema CBS.
    ) else (
        echo [RIAVVIO - INCERTO] Operazioni file pendenti non classificabili in sicurezza.
        echo Il toolkit mantiene il blocco prudenziale.
    )
    echo.
)

if /I "!FREE_GB_INT!"=="UNKNOWN" (
    echo [SPAZIO - NON CONCLUSIVO] Misura non disponibile; nessuna soglia applicata.
    echo.
) else if "!ARCH_BITS!"=="64" (
    if !FREE_GB_INT! LSS 10 (
        echo [SPAZIO - ATTENZIONE FORTE] Solo !FREE_GB! GB liberi su %SystemDrive%.
        echo Prima di Windows Update o di una riparazione DISM e' prudente
        echo liberare altro spazio. I 20 GB sono una soglia consigliata
        echo per gli aggiornamenti importanti, non un requisito rigido di DISM.
        echo.
        set /a REC_COUNT+=1
    ) else if !FREE_GB_INT! LSS 20 (
        echo [SPAZIO - AVVISO] !FREE_GB! GB liberi su %SystemDrive%.
        echo DISM puo' essere eseguito, ma per aggiornamenti importanti
        echo e' consigliabile avere almeno 20 GB liberi.
        echo.
        set /a REC_COUNT+=1
    ) else (
        echo [SPAZIO] !FREE_GB! GB liberi: disponibilita' adeguata.
        echo.
    )
)

if "!ARCH_BITS!"=="32" if /I not "!FREE_GB_INT!"=="UNKNOWN" (
    if !FREE_GB_INT! LSS 8 (
        echo [SPAZIO - ATTENZIONE FORTE] Solo !FREE_GB! GB liberi su %SystemDrive%.
        echo Prima di Windows Update o DISM e' prudente liberare altro spazio.
        echo.
        set /a REC_COUNT+=1
    ) else if !FREE_GB_INT! LSS 16 (
        echo [SPAZIO - AVVISO] !FREE_GB! GB liberi su %SystemDrive%.
        echo Per aggiornamenti importanti e' consigliabile avere almeno 16 GB.
        echo.
        set /a REC_COUNT+=1
    ) else (
        echo [SPAZIO] !FREE_GB! GB liberi: disponibilita' adeguata.
        echo.
    )
)

if /I "!DNS_OK!"=="INCONCLUSIVE" (
    echo [RETE - DNS] Sonda DNS non conclusiva ^(!DNS_DIAG!^).
    echo Non dimostra un guasto DNS. Verificare solo se gli aggiornamenti falliscono.
    echo.
    set /a REC_COUNT+=1
) else if /I "!DNS_OK!"=="NO" (
    echo [RETE - DNS] Sonda DNS negativa: verificare prima di intervenire.
    echo.
    set /a REC_COUNT+=1
)

if /I "!TCP_MS_OK!"=="NO" (
    echo [RETE - TCP] Connessione TCP 443 verso www.microsoft.com fallita.
    echo Controllare rete, VPN, firewall o proxy.
    echo.
    set /a REC_COUNT+=1
)

if /I "!TCP_WU_OK!"=="NO" (
    echo [RETE - TCP] Connessione TCP 443 verso Windows Update fallita.
    echo Host: download.windowsupdate.com
    echo Controllare rete, VPN, firewall o proxy.
    echo.
    set /a REC_COUNT+=1
)

if /I "!NETWORK_STATUS!"=="PARZIALE" (
    echo [RETE] Connessioni TCP 443 riuscite, ma la sonda DNS non e' conclusiva.
    echo        Nessun reset di rete viene proposto automaticamente.
    echo.
)

if /I "!NETWORK_STATUS!"=="OK" (
    echo [RETE] DNS e TCP 443 verso Microsoft/Windows Update: OK.
    if /I "!HTTP_MS_STATUS!"=="NON CONCLUSIVO" (
        echo        La richiesta HTTPS web non e' conclusiva, ma NON viene
        echo        considerata un errore perche' DNS e TCP 443 funzionano.
    )
    echo.
)

if /I "!WUA_START!"=="Disabled" (
    echo [SERVIZIO] Windows Update e' DISABLED. Verificare errore 0x80070422.
    echo.
    set /a REC_COUNT+=1
)

if /I "!BITS_START!"=="Disabled" (
    echo [SERVIZIO] BITS e' DISABLED: i download possono non funzionare.
    echo.
    set /a REC_COUNT+=1
)

if /I "!WSUS_POLICY!"=="YES" (
    echo [WSUS] Il PC risulta configurato per usare un server WSUS.
    echo Se il PC e' gestito da un'organizzazione, non modificarlo.
    echo.
    set /a REC_COUNT+=1
)

if /I "!TARGET_POLICY!"=="YES" (
    echo [INFO POLICY] E' attiva una versione target per gli aggiornamenti
    echo               funzionalita': !TARGET_PRODUCT! !TARGET_VERSION!
    if /I "!TARGET_VERSION!"=="!DISPLAYVERSION!" (
        echo               Coincide con la versione Windows installata.
        echo               Puo' impedire il passaggio automatico a una
        echo               release successiva finche' non viene aggiornata.
    )
    echo               Non viene rimossa automaticamente.
    echo.
) else if /I "!WU_POLICY_PRESENT!"=="YES" (
    echo [INFO POLICY] La chiave criteri Windows Update esiste, ma non sono
    echo               state rilevate policy Target Release o WSUS attive.
    echo               La sola presenza della chiave NON indica un blocco.
    echo.
)

if /I "!COMP_HEALTH!"=="REPAIRABLE" (
    echo [COMPONENT STORE] CheckHealth segnala RIPARABILE.
    echo Usa [2]: confermera' con ScanHealth e usera' RestoreHealth
    echo solo se il danno viene confermato.
    echo.
    set /a REC_COUNT+=1
) else if /I "!COMP_HEALTH!"=="NONREPAIRABLE" (
    echo [COMPONENT STORE] CheckHealth segnala NON RIPARABILE.
    echo Usa [2]: ScanHealth confermera' lo stato prima di decidere.
    echo Nessuna riparazione aggressiva viene avviata sul solo flag rapido.
    echo.
    set /a REC_COUNT+=1
) else if /I "!COMP_HEALTH!"=="UNKNOWN" (
    echo [COMPONENT STORE] Stato rapido non determinabile.
    echo [2] tentera' ScanHealth prima di qualsiasi riparazione.
    echo.
    set /a REC_COUNT+=1
)

if "!REC_COUNT!"=="0" (
    echo [NESSUNA CAUSA EVIDENTE]
    echo Component Store: !COMP_HEALTH!
    echo.
    echo Se Windows Update funziona, non e necessario alcun reset.
    echo Solo se il problema persiste, ordine consigliato:
    echo   1. Strumento di risoluzione problemi Microsoft.
    echo   2. Se il problema continua, [2] Riparazione intelligente.
    echo      La v0.3.11 conferma con ScanHealth prima di usare RestoreHealth.
    echo   3. [3] Reset componenti conservativo.
    echo   4. [4] Reset avanzato solo se necessario.
)
exit /b 0
:DISM_SFC
set "DISM_REPAIR_RC="
set "DISM_SCAN_RC="
set "DISM_POST_SCAN_RC="
set "SFC_RC="
set "SFC_STATUS=UNKNOWN"
set "SFC_CLASS_SOURCE=UNKNOWN"
set "SFC_SR_COUNT=0"
set "SFC_PASSES=0"
set "SFC_ANY_REPAIRS=NO"
set "COMP_HEALTH=UNKNOWN"
cls
echo ================================================================
echo        RIPARAZIONE INTELLIGENTE - DISM + SFC
echo ================================================================
echo.
echo Flusso diagnostico conservativo del toolkit:
echo.
echo   1. DISM CheckHealth      ^(legge lo stato registrato^)
echo   2. DISM ScanHealth       ^(conferma sempre lo stato reale^)
echo   3. DISM RestoreHealth    ^(SOLO se ScanHealth conferma Repairable^)
echo   4. Se riparo: controllo reboot + nuova ScanHealth.
echo   5. SFC /scannow          ^(UN SOLO passaggio automatico^)
echo.
echo Nota: CheckHealth puo' riflettere un flag precedente/transitorio.
echo Per questo v0.3.11 non usa piu' REPAIRABLE come verdetto finale
echo senza una conferma ScanHealth.
echo.
call :GetRebootPending
if errorlevel 1 set "PENDING_REBOOT=UNKNOWN"
if /I not "!PENDING_REBOOT!"=="NO" (
    echo [BLOCCATO] Riavvio sistema/servicing richiesto o non determinabile.
    echo Sorgente: !PENDING_REBOOT_SOURCE!
    echo Riavvia Windows prima di eseguire DISM/SFC.
    call :Log "[SMART REPAIR] Bloccato: reboot=!PENDING_REBOOT! source=!PENDING_REBOOT_SOURCE!."
    echo.
    pause
    goto :MENU
)
choice /C SN /N /M "Procedere? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :MENU

echo.
echo ------------------------------------------------
echo FASE 1 - CHECKHEALTH
echo ------------------------------------------------
call :GetComponentHealthQuick
set "QUICK_HEALTH_RC=!ERRORLEVEL!"
echo Stato registrato: !COMP_HEALTH!
if not "!QUICK_HEALTH_RC!"=="0" (
    echo [AVVISO] CheckHealth non conclusivo. Provo comunque ScanHealth.
)

echo.
echo ------------------------------------------------
echo FASE 2 - SCANHEALTH DI CONFERMA
echo ------------------------------------------------
if /I "!COMP_HEALTH!"=="REPAIRABLE" echo CheckHealth segnala REPAIRABLE: verifico che il flag sia ancora attuale.
if /I "!COMP_HEALTH!"=="NONREPAIRABLE" echo CheckHealth segnala NONREPAIRABLE: verifico con scansione approfondita.
if /I "!COMP_HEALTH!"=="HEALTHY" echo CheckHealth e' HEALTHY: eseguo comunque la scansione approfondita prima di decidere.
if /I "!COMP_HEALTH!"=="UNKNOWN" echo CheckHealth non e' conclusivo: ScanHealth determinera' lo stato.
call :GetComponentHealthDeep
set "DISM_SCAN_RC=!ERRORLEVEL!"
echo ScanHealth: stato=!COMP_HEALTH! RC=!DISM_SCAN_RC! RestartNeeded=!COMP_RESTART_NEEDED!
if not "!DISM_SCAN_RC!"=="0" goto :DISM_SCAN_FAILED
if /I not "!COMP_RESTART_NEEDED!"=="NO" goto :DISM_SCAN_REBOOT_BLOCKED
rem Anche una scansione riuscita puo' coincidere con un riavvio pendente.
call :GetRebootPending
set "DISM_SCAN_REBOOT_RC=!ERRORLEVEL!"
if not "!DISM_SCAN_REBOOT_RC!"=="0" goto :DISM_SCAN_REBOOT_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :DISM_SCAN_REBOOT_BLOCKED

if /I "!COMP_HEALTH!"=="NONREPAIRABLE" goto :DISM_NONREPAIRABLE
if /I "!COMP_HEALTH!"=="REPAIRABLE" goto :DISM_RESTORE
if /I "!COMP_HEALTH!"=="HEALTHY" goto :SFC_ONLY

echo.
echo [ERRORE] Impossibile determinare lo stato del Component Store.
echo Per sicurezza non eseguo RestoreHealth o SFC automaticamente.
echo Controlla il log DISM e usa [7] Esporta diagnostica.
call :Log "[SMART REPAIR] ScanHealth non conclusivo RC=!DISM_SCAN_RC!. Stop."
echo.
pause
goto :MENU

:DISM_SCAN_FAILED
echo.
echo [BLOCCATO] ScanHealth non completato oppure protocollo DISM non valido.
echo RC=!DISM_SCAN_RC! Stato=!COMP_HEALTH! RestartNeeded=!COMP_RESTART_NEEDED!
echo Non eseguo RestoreHealth o SFC: consulta i log e la diagnostica.
call :Log "[SMART REPAIR] SCAN_FAILED RC=!DISM_SCAN_RC! Health=!COMP_HEALTH! Restart=!COMP_RESTART_NEEDED!."
echo.
pause
goto :MENU

:DISM_SCAN_REBOOT_BLOCKED
echo.
echo [BLOCCATO] Dopo ScanHealth, riavvio necessario o stato non certo.
echo RestartNeeded=!COMP_RESTART_NEEDED! Reboot=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE!
echo Riavvia Windows e ripeti la diagnosi prima di riparare.
call :Log "[SMART REPAIR] SCAN_REBOOT_BLOCKED Restart=!COMP_RESTART_NEEDED! Reboot=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE!."
echo.
pause
goto :MENU

:DISM_RESTORE
echo.
echo ------------------------------------------------
echo FASE 3 - RESTOREHEALTH
echo ------------------------------------------------
echo ScanHealth ha confermato che il Component Store e' RIPARABILE.
echo Avvio DISM /RestoreHealth...
DISM.exe /Online /Cleanup-Image /RestoreHealth >"%WORKFILE%" 2>&1
set "DISM_REPAIR_RC=!ERRORLEVEL!"
type "%WORKFILE%"
>>"%LOG%" echo [DISM RestoreHealth] RC=!DISM_REPAIR_RC!
type "%WORKFILE%" >>"%LOG%"
del /q "%WORKFILE%" >nul 2>&1

if "!DISM_REPAIR_RC!"=="3010" (
    echo.
    echo [OK] DISM /RestoreHealth completato e richiede un riavvio.
    echo SFC viene rimandato fino al riavvio per non lavorare su uno stato pendente.
    call :Log "[SMART REPAIR] RestoreHealth RC=3010: riavvio richiesto, SFC rimandato."
    echo.
    pause
    goto :MENU
)
if not "!DISM_REPAIR_RC!"=="0" (
    echo.
    echo [ERRORE] DISM /RestoreHealth non e' terminato correttamente.
    echo SFC NON verra' avviato automaticamente.
    echo.
    echo Se DISM segnala file sorgente mancanti, Microsoft prevede
    echo l'uso di una sorgente Windows valida con /Source e /LimitAccess,
    echo oppure una reinstallazione di riparazione.
    call :Log "[SMART REPAIR] RestoreHealth fallito RC=!DISM_REPAIR_RC!. SFC saltato."
    echo.
    pause
    goto :MENU
)

echo.
echo [OK] DISM /RestoreHealth ha restituito RC=0.
echo [VERIFICA] Controllo il riavvio prima di ogni altra operazione...
call :GetRebootPending
set "DISM_POST_REBOOT_RC=!ERRORLEVEL!"
if not "!DISM_POST_REBOOT_RC!"=="0" goto :DISM_POST_REBOOT_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :DISM_POST_REBOOT_BLOCKED

echo [VERIFICA] Nuova scansione completa del Component Store post-riparazione...
echo [INFO] La scansione puo' richiedere diversi minuti.
call :GetComponentHealthDeep
set "DISM_POST_SCAN_RC=!ERRORLEVEL!"
echo Post-RestoreHealth: stato=!COMP_HEALTH! RC=!DISM_POST_SCAN_RC! RestartNeeded=!COMP_RESTART_NEEDED!
if not "!DISM_POST_SCAN_RC!"=="0" goto :DISM_POST_STORE_BLOCKED
if /I not "!COMP_HEALTH!"=="HEALTHY" goto :DISM_POST_STORE_BLOCKED
if /I not "!COMP_RESTART_NEEDED!"=="NO" goto :DISM_POST_STORE_BLOCKED

rem Una verifica post-riparazione non sostituisce il controllo reboot finale.
call :GetRebootPending
set "DISM_POST_REBOOT_RC=!ERRORLEVEL!"
if not "!DISM_POST_REBOOT_RC!"=="0" goto :DISM_POST_REBOOT_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :DISM_POST_REBOOT_BLOCKED
echo [OK] Component Store verificato HEALTHY. Avvio un unico SFC /scannow.
goto :RUN_SFC

:DISM_POST_STORE_BLOCKED
echo.
echo [BLOCCATO] RestoreHealth RC=0, ma lo stato post-riparazione non e' confermato HEALTHY.
echo ScanHealth RC=!DISM_POST_SCAN_RC! Health=!COMP_HEALTH! RestartNeeded=!COMP_RESTART_NEEDED!
echo SFC rimandato: controlla DISM.log e valuta riavvio o sorgente di riparazione valida.
call :Log "[SMART REPAIR] POST_STORE_BLOCKED RestoreRC=!DISM_REPAIR_RC! PostRC=!DISM_POST_SCAN_RC! Health=!COMP_HEALTH! Restart=!COMP_RESTART_NEEDED!."
echo.
pause
goto :MENU

:DISM_POST_REBOOT_BLOCKED
echo.
echo [BLOCCATO] RestoreHealth ha terminato, ma e' richiesto un riavvio o la verifica non e' conclusiva.
echo Reboot=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! ProbeRC=!DISM_POST_REBOOT_RC!
echo SFC rimandato. Riavvia Windows e ripeti la diagnosi.
call :Log "[SMART REPAIR] POST_REBOOT_BLOCKED RestoreRC=!DISM_REPAIR_RC! Reboot=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! ProbeRC=!DISM_POST_REBOOT_RC!."
echo.
pause
goto :MENU
:SFC_ONLY
echo.
echo ------------------------------------------------
echo FASE 3 - RESTOREHEALTH NON NECESSARIO
echo ------------------------------------------------
echo ScanHealth ha confermato Component Store HEALTHY.
echo DISM /RestoreHealth viene saltato per evitare un'azione inutile.
echo.
echo SFC controllera' ora i file di sistema protetti.
goto :RUN_SFC
:RUN_SFC
echo.
echo ------------------------------------------------
echo FASE 4 - SFC /SCANNOW (un solo passaggio)
echo ------------------------------------------------
rem Verifica finale prima di SFC: nessun comando se il reboot e' incerto.
call :GetRebootPending
set "SFC_REBOOT_RC=!ERRORLEVEL!"
if not "!SFC_REBOOT_RC!"=="0" goto :SFC_REBOOT_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :SFC_REBOOT_BLOCKED
call :RunSfcPass 1
if /I "!SFC_STATUS!"=="REPAIRED" set "SFC_ANY_REPAIRS=YES"

echo.
echo ================================================================
echo RISULTATO DISM / SFC
echo ================================================================
echo Component Store       : !COMP_HEALTH!
if defined DISM_REPAIR_RC echo DISM RestoreHealth RC  : !DISM_REPAIR_RC!
if defined DISM_SCAN_RC echo DISM ScanHealth RC     : !DISM_SCAN_RC!
if defined DISM_POST_SCAN_RC echo DISM Scan post-repair: !DISM_POST_SCAN_RC!
echo Passaggi SFC eseguiti: !SFC_PASSES!
echo SFC ultimo exit code : !SFC_RC!
echo Stato SFC finale     : !SFC_STATUS!
echo Fonte classificazione: !SFC_CLASS_SOURCE! ^(!SFC_SR_COUNT! righe [SR]^)
if /I "!SFC_STATUS!"=="CLEAN" echo [OK] Non risultano violazioni nella sessione SFC analizzata.
if /I "!SFC_STATUS!"=="REPAIRED" echo [RIPARATO] SFC ha registrato riparazioni. NON significa verifica finale CLEAN.
if /I "!SFC_STATUS!"=="UNREPAIRED" echo [AVVISO] SFC segnala file non riparati. Esamina CBS.log prima di altri interventi.
if /I "!SFC_STATUS!"=="FAILED" echo [ERRORE] SFC non ha completato correttamente l'operazione.
if /I "!SFC_STATUS!"=="UNKNOWN" echo [AVVISO] Esito SFC non conclusivo, non dichiarare successo.
echo.
if /I "!SFC_ANY_REPAIRS!"=="YES" echo [AZIONE] Dopo il riavvio, verifica senza riparare con sfc /verifyonly in CMD amministrativo.
echo Non vengono eseguiti altri passaggi SFC automatici.
echo.
call :Log "[SMART REPAIR] RESULT Store=!COMP_HEALTH! RestoreRC=!DISM_REPAIR_RC! ScanRC=!DISM_SCAN_RC! PostScanRC=!DISM_POST_SCAN_RC! SFCStatus=!SFC_STATUS! SFCRC=!SFC_RC! Passes=!SFC_PASSES!."
pause
goto :MENU

:SFC_REBOOT_BLOCKED
echo.
echo [BLOCCATO] Riavvio pendente o stato non verificabile prima di SFC.
echo Stato=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! ProbeRC=!SFC_REBOOT_RC!
echo Non eseguo SFC. Riavvia Windows e ripeti la diagnosi.
call :Log "[SMART REPAIR] SFC_REBOOT_BLOCKED State=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! RC=!SFC_REBOOT_RC!."
echo.
pause
goto :MENU


:RunSfcPass
set /a SFC_PASSES+=1
set "SFC_STATUS=UNKNOWN"
set "SFC_CLASS_SOURCE=UNKNOWN"
set "SFC_SR_COUNT=0"
set "SFC_CBS_START_BYTES=-1"
set "SFC_CBS_START_ID=0"
set "SFC_CBS_START_TIME="
set "SFC_MARK_VALID=NO"
set "SFC_CBS_ROTATED=UNKNOWN"
set "SFC_CLASS_RC=1"
set "SFC_MARKFILE=%WURA_WORKDIR%\WURA_SFC_Mark_%RANDOM%_%RANDOM%.tmp"
set "SFC_CLASSFILE=%WURA_WORKDIR%\WURA_SFC_Class_%RANDOM%_%RANDOM%.tmp"
set "SFC_DETAILFILE=%WURA_WORKDIR%\WURA_SFC_SR_%RANDOM%_%RANDOM%.tmp"
del /q "!SFC_MARKFILE!" "!SFC_CLASSFILE!" "!SFC_DETAILFILE!" >nul 2>&1

echo.
echo [SFC] Passaggio %~1...

rem Salva byte-offset, identita' e orario di CBS.log prima di SFC.
rem Le righe sono stringhe indipendenti per evitare ambiguita' PowerShell.
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$p=Join-Path $env:SystemRoot 'Logs\CBS\CBS.log';try{$fi=if(Test-Path -LiteralPath $p){Get-Item -LiteralPath $p -ErrorAction Stop}else{$null};$n=if($null -ne $fi){$fi.Length}else{-1};$id=if($null -ne $fi){$fi.CreationTimeUtc.Ticks}else{0};$tm=Get-Date -Format 'yyyy-MM-dd HH:mm:ss';$a=New-Object 'System.Collections.Generic.List[string]';[void]$a.Add('BYTES='+[string]$n);[void]$a.Add('ID='+[string]$id);[void]$a.Add('TIME='+[string]$tm);[IO.File]::WriteAllLines($env:SFC_MARKFILE,$a.ToArray(),[Text.Encoding]::ASCII);exit 0}catch{exit 1}" >nul 2>&1
)
if exist "!SFC_MARKFILE!" for /f "usebackq tokens=1,* delims==" %%A in ("!SFC_MARKFILE!") do (
    if /I "%%A"=="BYTES" set "SFC_CBS_START_BYTES=%%B"
    if /I "%%A"=="ID" set "SFC_CBS_START_ID=%%B"
    if /I "%%A"=="TIME" set "SFC_CBS_START_TIME=%%B"
)
del /q "!SFC_MARKFILE!" >nul 2>&1

>>"%LOG%" echo [SFC MARK pass %~1] Bytes=!SFC_CBS_START_BYTES! Id=!SFC_CBS_START_ID! Time=!SFC_CBS_START_TIME!

rem SFC resta collegato alla console: l'utente vede il progresso in tempo reale.
sfc /scannow
set "SFC_RC=!ERRORLEVEL!"

rem Classificazione primaria: solo le nuove voci [SR] di questa esecuzione.
rem Se CBS.log ruota, il filtro temporale serve al log diagnostico.
rem Un frammento di CBS non basta a confermare lo stato delle riparazioni.
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$status='UNKNOWN';$source='CBS_UNAVAILABLE';$sr=@();$p=Join-Path $env:SystemRoot 'Logs\CBS\CBS.log';[long]$start=-1;$markValid=[long]::TryParse($env:SFC_CBS_START_BYTES,[ref]$start);[long]$startId=0;$idValid=[long]::TryParse($env:SFC_CBS_START_ID,[ref]$startId);if(-not $markValid){$start=-1};if(-not $idValid){$startId=0};[datetime]$st=[datetime]::MinValue;$hasTime=[datetime]::TryParseExact($env:SFC_CBS_START_TIME,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$st);$rotated=$false;$partial=$false;if($start -ge 0 -and $startId -gt 0 -and (Test-Path -LiteralPath $p)){Start-Sleep -Milliseconds 1000;$fi=Get-Item -LiteralPath $p -ErrorAction Stop;$fs=[IO.FileStream]::new($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete));try{$rotated=($fs.Length -lt $start -or $fi.CreationTimeUtc.Ticks -ne $startId);if(-not $rotated){[void]$fs.Seek($start,[IO.SeekOrigin]::Begin)}else{$partial=$true};$rd=[IO.StreamReader]::new($fs,[Text.Encoding]::UTF8,$true,4096,$true);try{$txt=$rd.ReadToEnd()}finally{$rd.Dispose()}}finally{$fs.Dispose()};$sr=@($txt -split '\r?\n'|Where-Object{$_.Contains('[SR]')});if($rotated){if($hasTime){$cut=$st.AddSeconds(-2);$end=(Get-Date).AddSeconds(2);$sr=@($sr|Where-Object{if($_.Length -ge 19){$d=[datetime]::MinValue;if([datetime]::TryParseExact($_.Substring(0,19),'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$d)){$d -ge $cut -and $d -le $end}else{$false}}else{$false}})}else{$sr=@()}};if($sr.Count -gt 0){[IO.File]::WriteAllLines($env:SFC_DETAILFILE,[string[]]$sr,[Text.UTF8Encoding]::new($false));$bad=@($sr|Where-Object{$_ -match '(?i)\[SR\].*(Cannot repair|Could not repair|Repair failed|Could not reproject)'});$fixed=@($sr|Where-Object{$_ -match '(?i)\[SR\]\s+Repaired file\b'});$attempted=@($sr|Where-Object{$_ -match '(?i)\[SR\]\s+(Repairing corrupted file|Repairing file .* from store|Repairing [1-9][0-9]* components)'});$verified=@($sr|Where-Object{$_ -match '(?i)\[SR\].*Verify complete'});if($partial){$source='CBS_ROTATED_PARTIAL'}elseif($bad.Count -gt 0){$status='UNREPAIRED';$source='CBS_SR'}elseif($attempted.Count -gt 0){$seen=@{};$done=@{};$phase=0;$valid=$true;foreach($line in $sr){$msg=($line -split '\[SR\]',2)[1].Trim();if($msg -match '^Repairing [1-9][0-9]* components$'){if($phase -ne 0){$valid=$false};$phase=1;continue};if($phase -eq 1){if($msg -eq 'Beginning Verify and Repair transaction'){$phase=2;continue};$valid=$false;continue};if($msg -match '^Repairing file (.+) from store$'){$path=$Matches[1];$seen[$path]=1;if($phase -eq 2){$done[$path]=1}elseif($phase -ne 0){$valid=$false};continue};if($msg -match '^Repairing corrupted file|^Repairing [1-9]'){$valid=$false};if($phase -eq 2){if($msg -eq 'Repair complete' -and $done.Count -gt 0){$phase=3}else{$valid=$false};continue};if($phase -eq 3){if($msg -eq 'Committing transaction'){$phase=4}else{$valid=$false};continue};if($phase -eq 4){if($msg -match '^Verify and Repair Transaction completed\. All files and registry keys listed in this transaction\s+have been successfully repaired\.?$'){$phase=5}else{$valid=$false};continue};if($phase -eq 5){$valid=$false}};if($valid -and $phase -eq 5 -and $seen.Count -gt 0 -and $seen.Count -eq $done.Count){$status='REPAIRED';$source='CBS_SR'}else{$source='CBS_REPAIR_UNCONFIRMED'}}elseif($fixed.Count -gt 0){$status='REPAIRED';$source='CBS_SR'}elseif($verified.Count -gt 0){$status='CLEAN';$source='CBS_SR'}else{$source='CBS_SR_NO_VERDICT'}}else{$source=if($partial){'CBS_ROTATED_NO_SR'}else{'CBS_NO_NEW_SR'}}}else{$source='CBS_MARK_INVALID'};[int]$rc=1;$rcValid=[int]::TryParse($env:SFC_RC,[ref]$rc);if(-not $rcValid){$rc=1};if($rc -ne 0 -and $status -ne 'UNREPAIRED'){$status='FAILED';$source='SFC_EXITCODE'};$out=New-Object 'System.Collections.Generic.List[string]';[void]$out.Add(('STATUS='+[string]$status));[void]$out.Add(('SOURCE='+[string]$source));[void]$out.Add(('SR_COUNT='+[string]$sr.Count));[void]$out.Add(('MARK_VALID='+[string]$markValid));[void]$out.Add(('ROTATED='+[string]$rotated));[IO.File]::WriteAllLines($env:SFC_CLASSFILE,$out.ToArray(),[Text.Encoding]::ASCII);exit 0}catch{$et=$_.Exception.GetType().FullName;$em=($_.Exception.Message -replace '[\r\n=]',' ');if($em.Length -gt 400){$em=$em.Substring(0,400)};try{$out=New-Object 'System.Collections.Generic.List[string]';[void]$out.Add('STATUS=UNKNOWN');[void]$out.Add('SOURCE=CLASSIFIER_EXCEPTION');[void]$out.Add('SR_COUNT=0');[void]$out.Add('MARK_VALID=UNKNOWN');[void]$out.Add('ROTATED=UNKNOWN');[void]$out.Add(('ERROR_TYPE='+[string]$et));[void]$out.Add(('ERROR_MSG='+[string]$em));[IO.File]::WriteAllLines($env:SFC_CLASSFILE,$out.ToArray(),[Text.Encoding]::ASCII)}catch{};exit 2}" >nul 2>&1
    set "SFC_CLASS_RC=!ERRORLEVEL!"
)
rem Valida tutti i campi prima di usare STATUS per decidere altri passaggi SFC.
set "SFC_FIELD_STATUS=NO"
set "SFC_FIELD_SOURCE=NO"
set "SFC_FIELD_SR_COUNT=NO"
set "SFC_FIELD_MARK_VALID=NO"
set "SFC_FIELD_ROTATED=NO"
if exist "!SFC_CLASSFILE!" (
    for /f "usebackq tokens=1,* delims==" %%A in ("!SFC_CLASSFILE!") do (
        if /I "%%A"=="STATUS" (
            set "SFC_STATUS=%%B"
            set "SFC_FIELD_STATUS=YES"
        )
        if /I "%%A"=="SOURCE" (
            set "SFC_CLASS_SOURCE=%%B"
            set "SFC_FIELD_SOURCE=YES"
        )
        if /I "%%A"=="SR_COUNT" (
            set "SFC_SR_COUNT=%%B"
            set "SFC_FIELD_SR_COUNT=YES"
        )
        if /I "%%A"=="MARK_VALID" (
            set "SFC_MARK_VALID=%%B"
            set "SFC_FIELD_MARK_VALID=YES"
        )
        if /I "%%A"=="ROTATED" (
            set "SFC_CBS_ROTATED=%%B"
            set "SFC_FIELD_ROTATED=YES"
        )
    )
) else (
    set "SFC_CLASS_SOURCE=CLASSIFIER_FAILED_RC_!SFC_CLASS_RC!"
)
set "SFC_PROTOCOL_VALID=YES"
if not "!SFC_CLASS_RC!"=="0" set "SFC_PROTOCOL_VALID=NO"
if /I not "!SFC_FIELD_STATUS!"=="YES" set "SFC_PROTOCOL_VALID=NO"
if /I not "!SFC_FIELD_SOURCE!"=="YES" set "SFC_PROTOCOL_VALID=NO"
if /I not "!SFC_FIELD_SR_COUNT!"=="YES" set "SFC_PROTOCOL_VALID=NO"
if /I not "!SFC_FIELD_MARK_VALID!"=="YES" set "SFC_PROTOCOL_VALID=NO"
if /I not "!SFC_FIELD_ROTATED!"=="YES" set "SFC_PROTOCOL_VALID=NO"
set "SFC_STATUS_ALLOWED=NO"
for %%S in (CLEAN REPAIRED UNREPAIRED FAILED UNKNOWN) do if /I "!SFC_STATUS!"=="%%S" set "SFC_STATUS_ALLOWED=YES"
if /I not "!SFC_STATUS_ALLOWED!"=="YES" set "SFC_PROTOCOL_VALID=NO"
rem CLEAN richiede una lettura completa e verificabile della sessione corrente.
if /I "!SFC_STATUS!"=="CLEAN" (
    if /I not "!SFC_CLASS_SOURCE!"=="CBS_SR" set "SFC_PROTOCOL_VALID=NO"
    if /I not "!SFC_MARK_VALID!"=="True" set "SFC_PROTOCOL_VALID=NO"
    if /I not "!SFC_CBS_ROTATED!"=="False" set "SFC_PROTOCOL_VALID=NO"
    if "!SFC_SR_COUNT!"=="0" set "SFC_PROTOCOL_VALID=NO"
    if not "!SFC_RC!"=="0" set "SFC_PROTOCOL_VALID=NO"
)
rem Un verdetto di riparazione richiede righe [SR] e una sorgente CBS coerente.
if /I "!SFC_STATUS!"=="REPAIRED" (
    if /I not "!SFC_CBS_ROTATED!"=="False" set "SFC_PROTOCOL_VALID=NO"
    if not "!SFC_RC!"=="0" set "SFC_PROTOCOL_VALID=NO"
    if /I not "!SFC_MARK_VALID!"=="True" set "SFC_PROTOCOL_VALID=NO"
    if "!SFC_SR_COUNT!"=="0" set "SFC_PROTOCOL_VALID=NO"
    if /I not "!SFC_CLASS_SOURCE!"=="CBS_SR" set "SFC_PROTOCOL_VALID=NO"
)
if /I "!SFC_STATUS!"=="UNREPAIRED" (
    if /I not "!SFC_MARK_VALID!"=="True" set "SFC_PROTOCOL_VALID=NO"
    if "!SFC_SR_COUNT!"=="0" set "SFC_PROTOCOL_VALID=NO"
    if /I not "!SFC_CLASS_SOURCE!"=="CBS_SR" set "SFC_PROTOCOL_VALID=NO"
)
if /I "!SFC_PROTOCOL_VALID!"=="NO" (
    echo [AVVISO] Output classificatore SFC non coerente: risultato UNKNOWN. Consultare il log.
    >>"%LOG%" echo [SFC CLASSIFIER PROTOCOL INVALID pass %~1] ClassRC=!SFC_CLASS_RC! RawStatus=!SFC_STATUS! RawSource=!SFC_CLASS_SOURCE! RawSR=!SFC_SR_COUNT! MarkValid=!SFC_MARK_VALID! Rotated=!SFC_CBS_ROTATED!
    if exist "!SFC_CLASSFILE!" type "!SFC_CLASSFILE!" >>"%LOG%"
    set "SFC_STATUS=UNKNOWN"
    if "!SFC_CLASS_RC!"=="0" set "SFC_CLASS_SOURCE=CLASSIFIER_PROTOCOL_INVALID"
    set "SFC_SR_COUNT=0"
)

>>"%LOG%" echo [SFC SCANNOW pass %~1] RC=!SFC_RC! ClassRC=!SFC_CLASS_RC! Status=!SFC_STATUS! Source=!SFC_CLASS_SOURCE! SR=!SFC_SR_COUNT! MarkValid=!SFC_MARK_VALID! Rotated=!SFC_CBS_ROTATED!
if /I "!SFC_CLASS_SOURCE!"=="CLASSIFIER_EXCEPTION" (
    echo [AVVISO] Il classificatore CBS ha generato un'eccezione. Dettaglio nel log.
    >>"%LOG%" echo [SFC CLASSIFIER DETAIL pass %~1 BEGIN]
    type "!SFC_CLASSFILE!" >>"%LOG%"
    >>"%LOG%" echo [SFC CLASSIFIER DETAIL pass %~1 END]
)
if exist "!SFC_DETAILFILE!" (
    >>"%LOG%" echo [SFC CBS SR pass %~1 BEGIN]
    call :AppendCapturedTextFileToLog "!SFC_DETAILFILE!"
    >>"%LOG%" echo [SFC CBS SR pass %~1 END]
)

del /q "!SFC_CLASSFILE!" "!SFC_DETAILFILE!" >nul 2>&1
exit /b 0

:AppendCapturedTextFileToLog
set "CAPTURE_TEXT_FILE=%~1"
if not exist "!CAPTURE_TEXT_FILE!" exit /b 1
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{$r=[IO.StreamReader]::new($env:CAPTURE_TEXT_FILE,[Text.Encoding]::UTF8,$true);try{$t=$r.ReadToEnd()}finally{$r.Dispose()};$u=[Text.UTF8Encoding]::new($false);[IO.File]::AppendAllText($env:LOG,$t,$u);exit 0}catch{exit 1}" >nul 2>&1
    if not errorlevel 1 exit /b 0
)
type "!CAPTURE_TEXT_FILE!" >>"%LOG%"
exit /b 0
:DISM_NONREPAIRABLE
echo.
echo ================================================================
echo COMPONENT STORE NON RIPARABILE
echo ================================================================
echo.
echo Microsoft indica che un'immagine NON RIPARABILE non deve essere
echo sottoposta a tentativi ripetitivi di RestoreHealth.
echo.
echo Per sicurezza:
echo   - RestoreHealth NON viene eseguito;
echo   - SFC NON viene avviato automaticamente;
echo   - usa [5] per le opzioni di ripristino Windows.
call :Log "[SMART REPAIR] Component Store NONREPAIRABLE. Stop."
echo.
pause
goto :MENU
:STANDARD_RESET
cls
call :Log "[RESET CONSERVATIVO] ENTER."
echo ================================================================
echo       RESET COMPONENTI WINDOWS UPDATE - CONSERVATIVO
echo ================================================================
echo.
echo Arresta temporaneamente BITS e Windows Update.
echo SoftwareDistribution viene rinominata con timestamp.
echo catroot2 e' esclusa: richiede arresto verificato di CryptSvc.
echo Il reset e' PARZIALE rispetto al reset completo delle due cache.
echo Le cartelle rinominate NON vengono eliminate.
echo.
echo NOTA: rinominare SoftwareDistribution puo' far ripartire vuota la
echo cronologia VISUALIZZATA di Windows Update. Gli aggiornamenti gia'
echo installati restano installati.
echo.
choice /C SN /N /M "Procedere? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" (call :Log "[RESET CONSERVATIVO] Status=CANCELLED BeforeChanges=YES."& goto :MENU)
call :GetRebootPending
if errorlevel 1 set "PENDING_REBOOT=UNKNOWN"
if /I not "!PENDING_REBOOT!"=="NO" (
    echo.
    echo [BLOCCATO] Riavvio sistema/servicing richiesto o non determinabile.
    echo Sorgente: !PENDING_REBOOT_SOURCE!
    echo Riavvia Windows prima di reimpostare i componenti Windows Update.
    call :Log "[RESET CONSERVATIVO] Bloccato: reboot=!PENDING_REBOOT! source=!PENDING_REBOOT_SOURCE!."
    echo.
    pause
    goto :MENU
)
call :RequireRestorePoint "RESET_CONSERVATIVO"
if errorlevel 1 (
    echo [BLOCCATO] Reset conservativo annullato: manca un punto verificato.
    pause
    goto :MENU
)
call :GetRebootPending
if errorlevel 1 (call :Log "[RESET CONSERVATIVO] Status=BLOCKED RebootProbeFailed."& goto :MENU)
if /I not "!PENDING_REBOOT!"=="NO" (call :Log "[RESET CONSERVATIVO] Status=BLOCKED RebootChanged."& goto :MENU)
if /I not "!PENDING_FILE_RENAME!"=="NO" (echo [BLOCCATO] Operazioni file al riavvio presenti o non verificabili.& call :Log "[RESET CONSERVATIVO] Status=BLOCKED PFROPending."& pause& goto :MENU)
call :MakeResetStamp
if errorlevel 1 (call :Log "[RESET CONSERVATIVO] Status=BLOCKED ClockAnchorFailed."& echo [BLOCCATO] Impossibile acquisire il riferimento temporale.& pause& goto :MENU)
call :CaptureConservativeServiceStates
if errorlevel 1 (
    echo [ERRORE] Impossibile acquisire lo stato iniziale di BITS/Windows Update.
    call :Log "[RESET CONSERVATIVO] Stato servizi non acquisibile. Stop."
    pause
    goto :MENU
)
call :StopConservativeServices
if errorlevel 1 (
    echo.
    echo [ERRORE] BITS/Windows Update non si sono arrestati in sicurezza.
    echo SoftwareDistribution NON viene rinominata.
    call :RestoreConservativeServicesOriginal
    set "STOP_FAIL_RESTORE_RC=!ERRORLEVEL!"
    if not "!STOP_FAIL_RESTORE_RC!"=="0" echo [AVVISO] Ripristino stato servizi incompleto.
    set "RESET_STATUS=FAILED"
    if not "!STOP_FAIL_RESTORE_RC!"=="0" set "RESET_STATUS=PARTIAL"
    call :Log "[RESET CONSERVATIVO] Status=!RESET_STATUS! Stop fallito. RestoreRC=!STOP_FAIL_RESTORE_RC!."
    pause
    goto :MENU
)
set "CACHE_ADVANCED=NO"
call :RenameUpdateCachesConservative
set "CACHE_RC=!ERRORLEVEL!"
call :RestoreConservativeServicesOriginal
set "RESTORE_RC=!ERRORLEVEL!"
set "RESET_ERRORS=0"
set "RESET_PARTIAL=0"
set "RESET_CACHE_ACTIONS=0"
if "!CACHE_RC!"=="2" set "RESET_PARTIAL=1"
if /I "!CONS_SD_RENAMED!"=="YES" set /a RESET_CACHE_ACTIONS+=1
if /I "!CONS_CR_RENAMED!"=="YES" set /a RESET_CACHE_ACTIONS+=1
if not "!CACHE_RC!"=="0" if not "!CACHE_RC!"=="2" set /a RESET_ERRORS+=1
if not "!RESTORE_RC!"=="0" set /a RESET_ERRORS+=1
set "RESET_STATUS=SUCCESS"
if not "!RESET_ERRORS!"=="0" set "RESET_STATUS=FAILED"
if not "!CACHE_RC!"=="0" set "RESET_STATUS=FAILED"
if /I not "!RESET_STATUS!"=="SUCCESS" if not "!RESET_CACHE_ACTIONS!"=="0" set "RESET_STATUS=PARTIAL"
if /I "!CONS_SD_RENAMED!"=="UNKNOWN" set "RESET_STATUS=INDETERMINATE"
if /I "!CONS_CR_RENAMED!"=="UNKNOWN" set "RESET_STATUS=INDETERMINATE"
if not "!RESTORE_RC!"=="0" if /I not "!RESET_STATUS!"=="INDETERMINATE" set "RESET_STATUS=PARTIAL"
if /I "!RESET_STATUS!"=="SUCCESS" if "!RESET_CACHE_ACTIONS!"=="0" set "RESET_STATUS=NO_ACTION"
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" set "RESET_STATUS=INDETERMINATE"
call :Log "[RESET CONSERVATIVO] Status=!RESET_STATUS! Stamp=!RESETSTAMP! CacheRC=!CACHE_RC! RestoreRC=!RESTORE_RC! Partial=!RESET_PARTIAL! Actions=!RESET_CACHE_ACTIONS! SD=!CONS_SD_RENAMED! CR=!CONS_CR_RENAMED! Errors=!RESET_ERRORS!."
echo.
if /I "!RESET_STATUS!"=="INDETERMINATE" (
    echo [AVVISO] Esito cache non verificabile. Non ripetere automaticamente.
) else if !RESET_ERRORS! EQU 0 (
    if "!RESET_PARTIAL!"=="1" (
        if /I "!CONS_SD_RENAMED!"=="YES" (
            echo [OK/PARZIALE] SoftwareDistribution reimpostata; catroot2 lasciata invariata per sicurezza.
        ) else (
            echo [INFO/PARZIALE] SoftwareDistribution non era presente e catroot2 e' rimasta invariata.
            echo Nessuna cache e' stata rinominata in questo tentativo.
        )
        echo Nessun servizio di sicurezza/dipendente e' stato forzato.
    ) else if !RESET_CACHE_ACTIONS! EQU 0 (
        echo [INFO] Nessuna cache presente da rinominare; nessuna modifica eseguita.
    ) else (
        echo [OK] Reset conservativo completato. Cache rinominate: !RESET_CACHE_ACTIONS!.
    )
) else (
    echo [AVVISO] Reset terminato con !RESET_ERRORS! anomalia/e. Controllare il log.
)
echo Riavviare Windows e riprovare Windows Update.
echo.
pause
goto :MENU
:ADVANCED_RESET
cls
call :Log "[RESET AVANZATO] ENTER."
echo ================================================================
echo             RESET AVANZATO MICROSOFT
echo ================================================================
echo.
echo SOLO se troubleshooter, DISM+SFC e reset conservativo falliscono.
echo.
echo Esegue il reset delle cache dopo l'arresto controllato di
echo BITS, Windows Update e CryptSvc, ripristinando gli stati iniziali.
echo Salva gli ACL di riferimento ma NON li sovrascrive con ACL generici.
echo NON elimina qmgr*.dat e NON registra DLL in blocco.
echo Il reset Winsock e' opzionale con consenso separato.
echo Le cache rinominate restano recuperabili dal nome con timestamp.
echo.
choice /C SN /N /M "Confermi? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" (call :Log "[RESET AVANZATO] Status=CANCELLED BeforeChanges=YES."& goto :MENU)
call :GetRebootPending
if errorlevel 1 set "PENDING_REBOOT=UNKNOWN"
if /I not "!PENDING_REBOOT!"=="NO" (
    echo.
    echo [BLOCCATO] Riavvio sistema/servicing richiesto o non determinabile.
    echo Sorgente: !PENDING_REBOOT_SOURCE!
    echo Riavvia Windows prima del reset avanzato.
    call :Log "[RESET AVANZATO] Bloccato: reboot=!PENDING_REBOOT! source=!PENDING_REBOOT_SOURCE!."
    echo.
    pause
    goto :MENU
)
if /I not "!PENDING_FILE_RENAME!"=="NO" (
    echo.
    echo [BLOCCATO] Operazioni file al riavvio presenti o non determinabili.
    echo Classe: !PENDING_FILE_RENAME_CLASS!  Voci: !PENDING_FILE_RENAME_COUNT!
    echo Il reset avanzato richiede uno stato completamente pulito.
    call :Log "[RESET AVANZATO] Bloccato da PFRO class=!PENDING_FILE_RENAME_CLASS! count=!PENDING_FILE_RENAME_COUNT!."
    echo.
    pause
    goto :MENU
)
call :RequireRestorePoint "RESET_AVANZATO"
if errorlevel 1 (
    echo [BLOCCATO] Reset avanzato annullato: manca un punto verificato.
    pause
    goto :MENU
)
call :GetRebootPending
if errorlevel 1 (call :Log "[RESET AVANZATO] Status=BLOCKED RebootProbeFailed."& goto :MENU)
if /I not "!PENDING_REBOOT!"=="NO" (call :Log "[RESET AVANZATO] Status=BLOCKED RebootChanged."& goto :MENU)
if /I not "!PENDING_FILE_RENAME!"=="NO" (call :Log "[RESET AVANZATO] Status=BLOCKED PFROChanged."& goto :MENU)
call :MakeResetStamp
if errorlevel 1 (call :Log "[RESET AVANZATO] Status=BLOCKED ClockAnchorFailed."& echo [BLOCCATO] Impossibile acquisire il riferimento temporale.& pause& goto :MENU)
set "ABACK=%BACKUPDIR%\Advanced_!RESETSTAMP!"
mkdir "!ABACK!" >nul 2>&1
if not exist "!ABACK!\" (
    echo [ERRORE] Impossibile creare il backup avanzato: !ABACK!
    call :Log "[RESET AVANZATO] Impossibile creare backup. Stop."
    pause
    goto :MENU
)
set "SDDL_BACKUP_ERRORS=0"
sc.exe sdshow bits >"!ABACK!\BITS_SDDL.txt" 2>&1
if errorlevel 1 set /a SDDL_BACKUP_ERRORS+=1
sc.exe sdshow wuauserv >"!ABACK!\WUAUSERV_SDDL.txt" 2>&1
if errorlevel 1 set /a SDDL_BACKUP_ERRORS+=1
if !SDDL_BACKUP_ERRORS! GTR 0 (
    echo [ERRORE] Backup ACL BITS/Windows Update non completato.
    echo Reset avanzato annullato PRIMA di modificare gli ACL.
    call :Log "[RESET AVANZATO] Backup ACL fallito Errors=!SDDL_BACKUP_ERRORS!. Stop."
    pause
    goto :MENU
)
rem One PowerShell process owns the whole advanced critical section.
set "CACHE_ADVANCED=YES"
call :CacheIdentityAction ADV_RESET >"%WORKFILE%" 2>&1
set "ADV_SINGLE_RC=!ERRORLEVEL!"
type "%WORKFILE%" >>"%LOG%"
type "%WORKFILE%"
call :Log "[RESET AVANZATO] SingleProcessRC=!ADV_SINGLE_RC! Stamp=!RESETSTAMP!."
if not "!ADV_SINGLE_RC!"=="0" (
    if "!ADV_SINGLE_RC!"=="10" (
        echo [BLOCCATO] Reset non completato; nessuna modifica netta delle cache verificata dal motore.
    ) else (
        set "WURA_RECOVERY_REQUIRED=YES"
        echo [INDETERMINATE] Esito non verificato. Conservare journal e cache; non ripetere.
    )
    pause
    goto :MENU
)
set "SD_RENAMED=YES"
set "CR_RENAMED=YES"
set "ADV_ERRORS=0"
set "ADV_RESTORE_RC=0"
if not "!ADV_RESTORE_RC!"=="0" (
    echo [AVVISO] Ripristino stati servizi incompleto. Nessun reset Winsock tentato.
    call :Log "[RESET AVANZATO] RestoreRC=!ADV_RESTORE_RC!."
    set /a ADV_ERRORS+=1
) else (
    echo.
    echo [OPZIONALE] Winsock puo' essere azzerato se vi sono problemi di rete.
    echo L'operazione puo' alterare configurazioni di rete personalizzate.
    choice /C SN /N /M "Azzerare anche Winsock? [S=Si, N=No]: "
    if not "!ERRORLEVEL!"=="1" (
        call :Log "[RESET AVANZATO] Winsock SKIPPED by user."
    ) else (
        netsh winsock reset
        set "WINSOCK_RC=!ERRORLEVEL!"
        if not "!WINSOCK_RC!"=="0" set /a ADV_ERRORS+=1
        call :Log "[RESET AVANZATO] Winsock RC=!WINSOCK_RC!."
    )
)
echo.
set "RESET_STATUS=SUCCESS"
if not "!ADV_ERRORS!"=="0" set "RESET_STATUS=PARTIAL"
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" set "RESET_STATUS=INDETERMINATE"
call :Log "[RESET AVANZATO] Status=!RESET_STATUS! SD=!SD_RENAMED! CR=!CR_RENAMED! RestoreRC=!ADV_RESTORE_RC! Stamp=!RESETSTAMP!."
if !ADV_ERRORS! EQU 0 (
    echo [OK] Reset avanzato terminato senza errori rilevati.
) else (
    echo [AVVISO] Reset avanzato terminato con !ADV_ERRORS! errore/i operativo/i.
    echo Controllare il log e NON ripetere automaticamente il reset.
)
echo RIAVVIARE WINDOWS prima di riprovare Windows Update.
echo Backup avanzato: !ABACK!
echo.
pause
goto :MENU


:ClassifyAdvancedStopFailure
set "RESET_STATUS=FAILED"
set "ADV_FALLBACK=NO"
if /I "!ADV_STOP_FAILED_SERVICE!"=="cryptsvc" if "!ADV_STOP_REQUEST_RC!"=="0" if "!ADV_STOP_FAILURE_RC!"=="4" set "ADV_FALLBACK=YES"
if /I "!ADV_STOP_FAILED_SERVICE!"=="cryptsvc" if "!ADV_STOP_REQUEST_RC!"=="0" if "!ADV_STOP_FAILURE_RC!"=="3" set "ADV_FALLBACK=YES"
if /I "!ADV_FALLBACK!"=="YES" set "RESET_STATUS=BLOCKED"
if not "!ADV_STOP_RESTORE_RC!"=="0" (set "RESET_STATUS=PARTIAL"& set "ADV_FALLBACK=NO")
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" (set "RESET_STATUS=INDETERMINATE"& set "ADV_FALLBACK=NO")
exit /b 0

:EnsureRestoreHelper
rem Preparazione helper: solo dopo controllo SHA-256. Loggare OGNI errore iniziale.
set "RP_PREP_STAGE=INIT"
set "RP_PREP_REASON=UNKNOWN"
set "RP_PREP_RC=1"
set "RP_HELPER_DIR=%WURA_WORKDIR%"
set "RP_HELPER=!RP_HELPER_DIR!\WURA_RestoreHelper_RC15.ps1"
set "RP_HELPER_B64=!RP_HELPER_DIR!\WURA_RestoreHelper_RC15_%RANDOM%_%RANDOM%.b64"
set "RP_HELPER_TMP=!RP_HELPER_DIR!\WURA_RestoreHelper_RC15_%RANDOM%_%RANDOM%.ps1.tmp"
set "RP_HELPER_TRACE=%LOGDIR%\WURA_HelperPrep_%RANDOM%_%RANDOM%.txt"
if not exist "%PS%" (
    set "RP_PREP_REASON=POWERSHELL_MISSING"
    goto :EnsureRestoreHelper_FAILED
)
if exist "!RP_HELPER!" (
    set "RP_PREP_STAGE=VERIFY_EXISTING"
    set "RP_HASH_TARGET=!RP_HELPER!"
    call :VerifyRestoreHelperHash
    if not errorlevel 1 exit /b 0
    call :Log "[RESTORE POINT] Helper esistente non valido. Tenta rigenerazione verificata."
)
set "RP_PREP_STAGE=WRITE_BASE64"
>"!RP_HELPER_B64!" (
    echo IyBXVVJBX1JFU1RPUkVfSEVMUEVSX1JDMTUgLSBXaW5kb3dzIFBvd2VyU2hlbGwgNS4xIChBU0NJ
    echo SSBwcm90b2NvbCkKcGFyYW0oCiAgICBbVmFsaWRhdGVTZXQoJ0NSRUFURScsJ1ZFUklGWScsJ0ZJ
    echo TkRfUkVDRU5UJyldW3N0cmluZ10kQWN0aW9uLAogICAgW3N0cmluZ10kQ29udGV4dCA9ICcnLAog
    echo ICAgW3N0cmluZ10kUmVzdWx0UGF0aCwKICAgIFtzdHJpbmddJEV4cGVjdGVkSWQgPSAnJywKICAg
    echo IFtzdHJpbmddJEV4cGVjdGVkRGVzYyA9ICcnCikKJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdT
    echo dG9wJwokcmVjb3JkID0gW29yZGVyZWRdQHsKICAgIFNUQVRVUyA9ICdGQUlMRUQnOyBTVEFHRSA9
    echo ICdJTklUJzsgUkVBU09OID0gJ1VOS05PV04nOyBUWVBFID0gJ05PTkUnCiAgICBNRVNTQUdFID0g
    echo Jyc7IElEID0gJyc7IERFU0MgPSAnJzsgQUdFX01JTiA9ICcnCn0KZnVuY3Rpb24gU2FmZVZhbHVl
    echo KFtvYmplY3RdJHZhbHVlKSB7CiAgICAkcyA9IChbc3RyaW5nXSR2YWx1ZSkuTm9ybWFsaXplKFtU
    echo ZXh0Lk5vcm1hbGl6YXRpb25Gb3JtXTo6Rm9ybUQpCiAgICAkcyA9IFtyZWdleF06OlJlcGxhY2Uo
    echo JHMsJ1xwe01ufScsJycpCiAgICAkcyA9IFtyZWdleF06OlJlcGxhY2UoJHMsJ1teXHgyMC1ceDdF
    echo XHJcbl0nLFtUZXh0LlJlZ3VsYXJFeHByZXNzaW9ucy5NYXRjaEV2YWx1YXRvcl17cGFyYW0oJG0p
    echo ICgnVSt7MDpYNH0nIC1mIFtpbnRdW2NoYXJdJG0uVmFsdWVbMF0pfSkKICAgICRzID0gJHMuUmVw
    echo bGFjZSgiYHIiLCAnICcpLlJlcGxhY2UoImBuIiwgJyAnKS5SZXBsYWNlKCc9JywgJzonKQogICAg
    echo Zm9yZWFjaCAoJGNoIGluIEAoJyEnLCAnJScsICcmJywgJ3wnLCAnPCcsICc+JywgJ14nLCBbc3Ry
    echo aW5nXVtjaGFyXTM0KSkgeyAkcyA9ICRzLlJlcGxhY2UoJGNoLCAnICcpIH0KICAgIGlmICgkcy5M
    echo ZW5ndGggLWd0IDQyMCkgeyAkcyA9ICRzLlN1YnN0cmluZygwLDQyMCkgfQogICAgcmV0dXJuICRz
    echo Cn0KZnVuY3Rpb24gU2F2ZVJlc3VsdCB7CiAgICAkbGluZXMgPSBOZXctT2JqZWN0ICdTeXN0ZW0u
    echo Q29sbGVjdGlvbnMuR2VuZXJpYy5MaXN0W3N0cmluZ10nCiAgICBmb3JlYWNoICgka2V5IGluICRy
    echo ZWNvcmQuS2V5cykgeyBbdm9pZF0kbGluZXMuQWRkKCRrZXkgKyAnPScgKyAoU2FmZVZhbHVlICRy
    echo ZWNvcmRbJGtleV0pKSB9CiAgICBbSU8uRmlsZV06OldyaXRlQWxsTGluZXMoJFJlc3VsdFBhdGgs
    echo ICRsaW5lcy5Ub0FycmF5KCksIFtUZXh0LkVuY29kaW5nXTo6QVNDSUkpCn0KZnVuY3Rpb24gUG9p
    echo bnRBZ2VNaW51dGVzKCRwb2ludCkgewogICAgIyBDcmVhdGlvblRpbWUgaXMgV01JIERNVEYsIG5v
    echo dCBhIG5vcm1hbCBJU08gdGltZXN0YW1wLiBDb252ZXJ0IGJlZm9yZSBjb21wYXJpbmcuCiAgICAk
    echo ZHQgPSBbTWFuYWdlbWVudC5NYW5hZ2VtZW50RGF0ZVRpbWVDb252ZXJ0ZXJdOjpUb0RhdGVUaW1l
    echo KFtzdHJpbmddJHBvaW50LkNyZWF0aW9uVGltZSkKICAgIHJldHVybiBbbWF0aF06OkZsb29yKChb
    echo RGF0ZVRpbWVdOjpOb3cgLSAkZHQpLlRvdGFsTWludXRlcykKfQpmdW5jdGlvbiBJc1JlY2VudCgk
    echo cG9pbnQpIHsKICAgIHRyeSB7CiAgICAgICAgJGFnZSA9IFBvaW50QWdlTWludXRlcyAkcG9pbnQK
    echo ICAgICAgICByZXR1cm4gKCRhZ2UgLWdlIC01IC1hbmQgJGFnZSAtbGUgMTQ0MCkKICAgIH0gY2F0
    echo Y2ggeyByZXR1cm4gJGZhbHNlIH0KfQpmdW5jdGlvbiBHZXRQb2ludHMgewogICAgcmV0dXJuIEAo
    echo R2V0LUNvbXB1dGVyUmVzdG9yZVBvaW50IC1FcnJvckFjdGlvbiBTdG9wKQp9CiRyYyA9IDEKdHJ5
    echo IHsKICAgIGlmIChbc3RyaW5nXTo6SXNOdWxsT3JXaGl0ZVNwYWNlKCRSZXN1bHRQYXRoKSkgeyB0
    echo aHJvdyAnUkVTVUxUX1BBVEhfTUlTU0lORycgfQogICAgU2F2ZVJlc3VsdAogICAgaWYgKCRBY3Rp
    echo b24gLWVxICdGSU5EX1JFQ0VOVCcpIHsKICAgICAgICAkcmVjb3JkWydTVEFHRSddID0gJ1FVRVJZ
    echo X1JFQ0VOVCcKICAgICAgICBTYXZlUmVzdWx0CiAgICAgICAgJHJlY2VudCA9IEAoR2V0UG9pbnRz
    echo IHwgV2hlcmUtT2JqZWN0IHsgJF8uRGVzY3JpcHRpb24gLWxpa2UgJ1dVUkFfKicgLWFuZCAoSXNS
    echo ZWNlbnQgJF8pIH0gfAogICAgICAgICAgICBTb3J0LU9iamVjdCAtUHJvcGVydHkgU2VxdWVuY2VO
    echo dW1iZXIgLURlc2NlbmRpbmcpCiAgICAgICAgaWYgKCRyZWNlbnQuQ291bnQgLWVxIDApIHsKICAg
    echo ICAgICAgICAgJHJlY29yZFsnU1RBVFVTJ10gPSAnTk9ORSc7ICRyZWNvcmRbJ1JFQVNPTiddID0g
    echo J05PTkVfRk9VTkQnOyAkcmMgPSAwCiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgICAgJHNlbGVj
    echo dGVkID0gJHJlY2VudFswXQogICAgICAgICAgICAkcmVjb3JkWydTVEFUVVMnXSA9ICdSRUNFTlQn
    echo OyAkcmVjb3JkWydSRUFTT04nXSA9ICdOT05FJwogICAgICAgICAgICAkcmVjb3JkWydJRCddID0g
    echo W3N0cmluZ10kc2VsZWN0ZWQuU2VxdWVuY2VOdW1iZXIKICAgICAgICAgICAgJHJlY29yZFsnREVT
    echo QyddID0gW3N0cmluZ10kc2VsZWN0ZWQuRGVzY3JpcHRpb24KICAgICAgICAgICAgJHJlY29yZFsn
    echo QUdFX01JTiddID0gW3N0cmluZ10oUG9pbnRBZ2VNaW51dGVzICRzZWxlY3RlZCkKICAgICAgICAg
    echo ICAgJHJjID0gMAogICAgICAgIH0KICAgICAgICAkcmVjb3JkWydTVEFHRSddID0gJ0NPTVBMRVRF
    echo JwogICAgfSBlbHNlaWYgKCRBY3Rpb24gLWVxICdWRVJJRlknKSB7CiAgICAgICAgJHJlY29yZFsn
    echo U1RBR0UnXSA9ICdRVUVSWV9FWElTVElORycKICAgICAgICBTYXZlUmVzdWx0CiAgICAgICAgJGl0
    echo ZW1zID0gQChHZXRQb2ludHMgfCBXaGVyZS1PYmplY3QgewogICAgICAgICAgICAoW3N0cmluZ10k
    echo Xy5TZXF1ZW5jZU51bWJlciAtZXEgJEV4cGVjdGVkSWQpIC1hbmQgKCRfLkRlc2NyaXB0aW9uIC1l
    echo cSAkRXhwZWN0ZWREZXNjKQogICAgICAgIH0pCiAgICAgICAgaWYgKCRpdGVtcy5Db3VudCAtbmUg
    echo MSkgewogICAgICAgICAgICAkcmVjb3JkWydSRUFTT04nXSA9ICdQT0lOVF9OT1RfRk9VTkQnCiAg
    echo ICAgICAgICAgIHRocm93ICdFWFBFQ1RFRF9QT0lOVF9OT1RfRk9VTkQnCiAgICAgICAgfQogICAg
    echo ICAgIGlmICgkRXhwZWN0ZWREZXNjIC1ub3RsaWtlICdXVVJBXyonIC1vciAtbm90IChJc1JlY2Vu
    echo dCAkaXRlbXNbMF0pKSB7CiAgICAgICAgICAgICRyZWNvcmRbJ1JFQVNPTiddID0gJ1BPSU5UX1RP
    echo T19PTERfT1JfSU5WQUxJRCcKICAgICAgICAgICAgdGhyb3cgJ1BPSU5UX1RPT19PTERfT1JfSU5W
    echo QUxJRCcKICAgICAgICB9CiAgICAgICAgJHJlY29yZFsnU1RBVFVTJ10gPSAnVkVSSUZJRUQnOyAk
    echo cmVjb3JkWydSRUFTT04nXSA9ICdOT05FJwogICAgICAgICRyZWNvcmRbJ0lEJ10gPSAkRXhwZWN0
    echo ZWRJZDsgJHJlY29yZFsnREVTQyddID0gJEV4cGVjdGVkRGVzYwogICAgICAgICRyZWNvcmRbJ0FH
    echo RV9NSU4nXSA9IFtzdHJpbmddKFBvaW50QWdlTWludXRlcyAkaXRlbXNbMF0pCiAgICAgICAgJHJl
    echo Y29yZFsnU1RBR0UnXSA9ICdDT01QTEVURSc7ICRyYyA9IDAKICAgIH0gZWxzZSB7CiAgICAgICAg
    echo JHJlY29yZFsnU1RBR0UnXSA9ICdQUkVDSEVDSycKICAgICAgICBTYXZlUmVzdWx0CiAgICAgICAg
    echo JGRlc2NyaXB0aW9uID0gJ1dVUkFfJyArICRDb250ZXh0ICsgJ18nICsgKEdldC1EYXRlIC1Gb3Jt
    echo YXQgJ3l5eXlNTWRkX0hIbW1zcycpICsgJ18nICsgKFtndWlkXTo6TmV3R3VpZCgpLlRvU3RyaW5n
    echo KCdOJykuU3Vic3RyaW5nKDAsOCkpCiAgICAgICAgJHJlY29yZFsnREVTQyddID0gJGRlc2NyaXB0
    echo aW9uCiAgICAgICAgJHJlY29yZFsnU1RBR0UnXSA9ICdDSEVDS1BPSU5UJwogICAgICAgICRyZWNv
    echo cmRbJ1JFQVNPTiddID0gJ0NIRUNLUE9JTlRfRkFJTEVEJwogICAgICAgIFNhdmVSZXN1bHQKICAg
    echo ICAgICBDaGVja3BvaW50LUNvbXB1dGVyIC1EZXNjcmlwdGlvbiAkZGVzY3JpcHRpb24gLVJlc3Rv
    echo cmVQb2ludFR5cGUgTU9ESUZZX1NFVFRJTkdTIC1FcnJvckFjdGlvbiBTdG9wCiAgICAgICAgJHJl
    echo Y29yZFsnU1RBR0UnXSA9ICdRVUVSWV9DUkVBVEVEX1BPSU5UJwogICAgICAgICRyZWNvcmRbJ1JF
    echo QVNPTiddID0gJ0NSRUFUSU9OX05PVF9WRVJJRklFRCcKICAgICAgICBTYXZlUmVzdWx0CiAgICAg
    echo ICAgJGZvdW5kID0gJG51bGwKICAgICAgICBmb3IgKCRpPTA7ICRpIC1sdCAxMDsgJGkrKykgewog
    echo ICAgICAgICAgICB0cnkgewogICAgICAgICAgICAgICAgJGZvdW5kSXRlbXMgPSBAKEdldFBvaW50
    echo cyB8IFdoZXJlLU9iamVjdCB7ICRfLkRlc2NyaXB0aW9uIC1lcSAkZGVzY3JpcHRpb24gfSkKICAg
    echo ICAgICAgICAgICAgIGlmICgkZm91bmRJdGVtcy5Db3VudCAtZXEgMSkgeyAkZm91bmQgPSAkZm91
    echo bmRJdGVtc1swXTsgYnJlYWsgfQogICAgICAgICAgICB9IGNhdGNoIHsgJHJlY29yZFsnTUVTU0FH
    echo RSddID0gU2FmZVZhbHVlICRfLkV4Y2VwdGlvbi5NZXNzYWdlIH0KICAgICAgICAgICAgaWYgKCRp
    echo IC1sdCA5KSB7IFN0YXJ0LVNsZWVwIC1TZWNvbmRzIDIgfQogICAgICAgIH0KICAgICAgICBpZiAo
    echo JG51bGwgLWVxICRmb3VuZCAtb3IgJG51bGwgLWVxICRmb3VuZC5TZXF1ZW5jZU51bWJlcikgeyB0
    echo aHJvdyAnQ1JFQVRJT05fTk9UX1ZFUklGSUVEJyB9CiAgICAgICAgJHJlY29yZFsnU1RBVFVTJ10g
    echo PSAnQ1JFQVRFRCcKICAgICAgICAkcmVjb3JkWydJRCddID0gW3N0cmluZ10kZm91bmQuU2VxdWVu
    echo Y2VOdW1iZXIKICAgICAgICAkcmVjb3JkWydBR0VfTUlOJ10gPSBbc3RyaW5nXShQb2ludEFnZU1p
    echo bnV0ZXMgJGZvdW5kKQogICAgICAgICRyZWNvcmRbJ1JFQVNPTiddID0gJ05PTkUnCiAgICAgICAg
    echo JHJlY29yZFsnTUVTU0FHRSddID0gJycKICAgICAgICAkcmVjb3JkWydTVEFHRSddID0gJ0NPTVBM
    echo RVRFJzsgJHJjID0gMAogICAgfQp9IGNhdGNoIHsKICAgICRyZWNvcmRbJ1RZUEUnXSA9IFNhZmVW
    echo YWx1ZSAkXy5FeGNlcHRpb24uR2V0VHlwZSgpLkZ1bGxOYW1lCiAgICAkcmVjb3JkWydNRVNTQUdF
    echo J10gPSBTYWZlVmFsdWUgJF8uRXhjZXB0aW9uLk1lc3NhZ2UKICAgIGlmICgkcmVjb3JkWydTVEFH
    echo RSddIC1lcSAnQ0hFQ0tQT0lOVCcpIHsKICAgICAgICAkbXNnID0gW3N0cmluZ10kXy5FeGNlcHRp
    echo b24uTWVzc2FnZQogICAgICAgIGlmICgkbXNnIC1tYXRjaCAnKD9pKSgyNFxzKihob3Vycz98b3Jl
    echo fHN0dW5kZW58aGV1cmVzPyl8cGFzdFxzKzI0fG9uZS57MCwyNX1kYXl8dWx0aW1vLnswLDI1fTI0
    echo KScpIHsKICAgICAgICAgICAgJHJlY29yZFsnUkVBU09OJ10gPSAnTElNSVRfMjRIJwogICAgICAg
    echo IH0gZWxzZWlmICgkbXNnIC1tYXRjaCAnKD9pKShzeXN0ZW0gcmVzdG9yZS57MCwzNX1kaXNhYmx8
    echo cHJvdGV6aW9uZS57MCwzNX1kaXNhdHRpdnxyZXN0b3JlLnswLDI1fW5vdCBlbmFibGVkKScpIHsK
    echo ICAgICAgICAgICAgJHJlY29yZFsnUkVBU09OJ10gPSAnUFJPVEVDVElPTl9ESVNBQkxFRCcKICAg
    echo ICAgICB9IGVsc2UgeyAkcmVjb3JkWydSRUFTT04nXSA9ICdDSEVDS1BPSU5UX0ZBSUxFRCcgfQog
    echo ICAgICAgIHRyeSB7CiAgICAgICAgICAgICRkaWFnID0gQChHZXQtQ2ltSW5zdGFuY2UgV2luMzJf
    echo U2VydmljZSAtRmlsdGVyICJOYW1lPSdWU1MnIE9SIE5hbWU9J3N3cHJ2JyIgLU9wZXJhdGlvblRp
    echo bWVvdXRTZWMgNSAtRXJyb3JBY3Rpb24gU3RvcCB8IFNvcnQtT2JqZWN0IE5hbWUgfCBGb3JFYWNo
    echo LU9iamVjdCB7ICRfLk5hbWUgKyAnOicgKyAkXy5TdGF0ZSArICcvJyArICRfLlN0YXJ0TW9kZSB9
    echo KQogICAgICAgICAgICBpZiAoJGRpYWcuQ291bnQgLWd0IDApIHsgJHJlY29yZFsnTUVTU0FHRSdd
    echo ID0gU2FmZVZhbHVlICgoJGRpYWcgLWpvaW4gJzsgJykgKyAnIHwgJyArICRtc2cpIH0KICAgICAg
    echo ICB9IGNhdGNoIHsgfQogICAgfSBlbHNlaWYgKCRyZWNvcmRbJ1NUQUdFJ10gLWVxICdRVUVSWV9S
    echo RUNFTlQnKSB7ICRyZWNvcmRbJ1JFQVNPTiddID0gJ1JFQURfRkFJTEVEJyB9CiAgICBlbHNlaWYg
    echo KCRyZWNvcmRbJ1JFQVNPTiddIC1lcSAnVU5LTk9XTicpIHsgJHJlY29yZFsnUkVBU09OJ10gPSAn
    echo RVhDRVBUSU9OJyB9CiAgICAkcmMgPSAxCn0gZmluYWxseSB7CiAgICB0cnkgeyBTYXZlUmVzdWx0
    echo IH0gY2F0Y2ggewogICAgICAgIFtDb25zb2xlXTo6RXJyb3IuV3JpdGVMaW5lKCdXVVJBX1JFU1VM
    echo VF9XUklURV9GQUlMRUQ6ICcgKyAkXy5FeGNlcHRpb24uTWVzc2FnZSkKICAgICAgICAkcmMgPSAy
    echo CiAgICB9Cn0KZXhpdCAkcmMK
)
if errorlevel 1 (
    set "RP_PREP_REASON=BASE64_WRITE_FAILED"
    goto :EnsureRestoreHelper_FAILED
)
set "RP_PREP_STAGE=DECODE_BASE64"
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try {$raw=[IO.File]::ReadAllText($env:RP_HELPER_B64,[Text.Encoding]::ASCII); $bytes=[Convert]::FromBase64String($raw); [IO.File]::WriteAllBytes($env:RP_HELPER_TMP,$bytes); exit 0} catch {[Console]::Error.WriteLine('WURA_HELPER_DECODE: '+$_.Exception.Message); exit 1}" >"!RP_HELPER_TRACE!" 2>&1
set "RP_PREP_RC=!ERRORLEVEL!"
if not "!RP_PREP_RC!"=="0" (
    set "RP_PREP_REASON=BASE64_DECODE_FAILED"
    goto :EnsureRestoreHelper_FAILED
)
set "RP_PREP_STAGE=VERIFY_TEMP_SHA256"
set "RP_HASH_TARGET=!RP_HELPER_TMP!"
call :VerifyRestoreHelperHash
set "RP_PREP_RC=!ERRORLEVEL!"
if not "!RP_PREP_RC!"=="0" (
    set "RP_PREP_REASON=TEMP_HASH_MISMATCH"
    goto :EnsureRestoreHelper_FAILED
)
set "RP_PREP_STAGE=INSTALL_VERIFIED_HELPER"
move /Y "!RP_HELPER_TMP!" "!RP_HELPER!" >nul 2>>"!RP_HELPER_TRACE!"
set "RP_PREP_RC=!ERRORLEVEL!"
if not "!RP_PREP_RC!"=="0" (
    set "RP_PREP_REASON=HELPER_INSTALL_FAILED"
    goto :EnsureRestoreHelper_FAILED
)
set "RP_PREP_STAGE=VERIFY_INSTALLED_SHA256"
set "RP_HASH_TARGET=!RP_HELPER!"
call :VerifyRestoreHelperHash
set "RP_PREP_RC=!ERRORLEVEL!"
if not "!RP_PREP_RC!"=="0" (
    set "RP_PREP_REASON=INSTALLED_HASH_MISMATCH"
    goto :EnsureRestoreHelper_FAILED
)
del /q "!RP_HELPER_B64!" >nul 2>&1
call :Log "[RESTORE POINT] HELPER_READY SHA256_VERIFIED."
exit /b 0
:EnsureRestoreHelper_FAILED
call :Log "[RESTORE POINT] HELPER_PREP_FAILED Stage=!RP_PREP_STAGE! Reason=!RP_PREP_REASON! RC=!RP_PREP_RC! Trace=!RP_HELPER_TRACE!."
echo [ERRORE] Modulo PowerShell non preparato: !RP_PREP_REASON!.
echo Dettaglio tecnico nel log WURA (fase !RP_PREP_STAGE!).
if exist "!RP_HELPER_TMP!" del /q "!RP_HELPER_TMP!" >nul 2>&1
del /q "!RP_HELPER_B64!" >nul 2>&1
exit /b 1
:VerifyRestoreHelperHash
if not defined RP_HASH_TARGET set "RP_HASH_TARGET=!RP_HELPER!"
if not exist "!RP_HASH_TARGET!" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { $actual=(Get-FileHash -LiteralPath $env:RP_HASH_TARGET -Algorithm SHA256 -ErrorAction Stop).Hash; if ($actual -eq '04ed1a61ccd9766e483e4e7d1439f5c3f98d37497ba31336b727eb75d4535d48') { exit 0 } else { [Console]::Error.WriteLine('WURA_HELPER_HASH_MISMATCH: '+$actual); exit 2 } } catch {[Console]::Error.WriteLine('WURA_HELPER_HASH_ERROR: '+$_.Exception.Message); exit 3}" >>"!RP_HELPER_TRACE!" 2>&1
exit /b !ERRORLEVEL!

:RequireRestorePoint
rem Fail-closed: verifica del punto (inclusa eta) prima di autorizzare un reset.
set "RP_CONTEXT=%~1"
if /I "!RP_SESSION_VERIFIED!"=="YES" (
    call :VerifySessionRestorePoint
    if not errorlevel 1 (
        echo [RIPRISTINO] Punto gia' verificato, ID !RP_SESSION_ID!.
        call :Log "[RESTORE POINT] REUSED_SESSION Context=!RP_CONTEXT! ID=!RP_SESSION_ID!."
        exit /b 0
    )
    set "RP_SESSION_VERIFIED=NO"
    echo [AVVISO] Il punto della sessione non e' piu' verificabile.
    call :Log "[RESTORE POINT] SESSION POINT LOST Context=!RP_CONTEXT!."
)
echo.
echo [PROTEZIONE] Prima di procedere: punto di ripristino Windows.
echo Il programma NON abilita Protezione sistema e NON modifica il registro.
echo Il punto NON e' un backup completo ne' ripristina tutte le cache.
echo Se il punto non e' verificabile, il reset viene bloccato.
echo.
call :FindRecentRestorePoint
if errorlevel 1 (
    if /I "!RP_RECENT_REASON!"=="HELPER_PREP_FAILED" (
        echo [BLOCCATO] Errore interno nel modulo punto di ripristino.
        echo Motivo: !RP_PREP_REASON! - fase !RP_PREP_STAGE!.
    ) else (
        echo [BLOCCATO] Impossibile consultare/verificare i punti di ripristino Windows.
        echo Motivo tecnico: !RP_RECENT_REASON! - PowerShell RC=!RP_RECENT_RC!.
        if defined RP_RECENT_MESSAGE echo Dettaglio Windows: !RP_RECENT_MESSAGE!
    )
    echo Nessun reset consentito. Controlla il log WURA.
    exit /b 1
)
if /I "!RP_RECENT_STATUS!"=="RECENT" (
    echo [TROVATO] Punto WURA recente: !RP_RECENT_DESC!
    echo           ID !RP_RECENT_ID! - eta' !RP_RECENT_AGE! minuti.
    echo Il punto potrebbe non coprire modifiche avvenute dopo la sua creazione.
    choice /C SN /N /M "Riutilizzare questo punto, dopo verifica? [S=Si, N=No]: "
    if "!ERRORLEVEL!"=="1" (
        set "RP_SESSION_ID=!RP_RECENT_ID!"
        set "RP_SESSION_DESC=!RP_RECENT_DESC!"
        call :VerifySessionRestorePoint
        if not errorlevel 1 (
            set "RP_SESSION_VERIFIED=YES"
            echo [OK] Punto esistente verificato, ID !RP_SESSION_ID!.
            call :Log "[RESTORE POINT] REUSED_EXISTING Context=!RP_CONTEXT! ID=!RP_SESSION_ID! Desc=!RP_SESSION_DESC!."
            exit /b 0
        )
        set "RP_SESSION_ID="
        set "RP_SESSION_DESC="
        echo [BLOCCATO] Verifica del punto esistente fallita. Nessun reset consentito.
        call :Log "[RESTORE POINT] EXISTING_VERIFICATION_FAILED Context=!RP_CONTEXT!."
        exit /b 1
    )
    echo [INFO] Hai rifiutato il riutilizzo. Un nuovo punto potrebbe essere limitato per 24 ore.
)
choice /C SN /N /M "Creare e verificare un nuovo punto? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" (
    call :Log "[RESTORE POINT] DECLINED Context=!RP_CONTEXT!."
    exit /b 1
)
call :CreateVerifiedRestorePoint
exit /b !ERRORLEVEL!
:FindRecentRestorePoint
set "RP_RECENT_STATUS=UNKNOWN"
set "RP_RECENT_ID="
set "RP_RECENT_DESC="
set "RP_RECENT_AGE="
set "RP_RECENT_REASON=UNKNOWN"
set "RP_RECENT_MESSAGE="
set "RP_RECENT_RC=NOT_RUN"
set "RP_RECENT_FILE=%LOGDIR%\WURA_Recent_%RANDOM%_%RANDOM%.tmp"
set "RP_RECENT_TRACE=%LOGDIR%\WURA_RecentTrace_%RANDOM%_%RANDOM%.txt"
call :Log "[RESTORE POINT] FIND_RECENT_BEGIN."
call :EnsureRestoreHelper
if errorlevel 1 (
    set "RP_RECENT_REASON=HELPER_PREP_FAILED"
    set "RP_RECENT_MESSAGE=Modulo PowerShell non disponibile o non verificato"
    call :Log "[RESTORE POINT] FIND_RECENT_ABORT HelperReason=!RP_PREP_REASON! Stage=!RP_PREP_STAGE!."
    exit /b 1
)
del /q "!RP_RECENT_FILE!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "!RP_HELPER!" -Action FIND_RECENT -ResultPath "!RP_RECENT_FILE!" >"!RP_RECENT_TRACE!" 2>&1
set "RP_RECENT_RC=!ERRORLEVEL!"
if exist "!RP_RECENT_FILE!" (
    for /f "usebackq tokens=1,* delims==" %%A in ("!RP_RECENT_FILE!") do (
        if /I "%%A"=="STATUS" set "RP_RECENT_STATUS=%%B"
        if /I "%%A"=="ID" set "RP_RECENT_ID=%%B"
        if /I "%%A"=="DESC" set "RP_RECENT_DESC=%%B"
        if /I "%%A"=="AGE_MIN" set "RP_RECENT_AGE=%%B"
        if /I "%%A"=="REASON" set "RP_RECENT_REASON=%%B"
        if /I "%%A"=="MESSAGE" set "RP_RECENT_MESSAGE=%%B"
    )
)
call :Log "[RESTORE POINT] FIND_RECENT RC=!RP_RECENT_RC! Status=!RP_RECENT_STATUS! Reason=!RP_RECENT_REASON! ID=!RP_RECENT_ID! Message=!RP_RECENT_MESSAGE! Trace=!RP_RECENT_TRACE!."
if not "!RP_RECENT_RC!"=="0" exit /b 1
if /I "!RP_RECENT_STATUS!"=="NONE" exit /b 0
if /I not "!RP_RECENT_STATUS!"=="RECENT" exit /b 1
if not defined RP_RECENT_ID exit /b 1
if not defined RP_RECENT_DESC exit /b 1
if not defined RP_RECENT_AGE exit /b 1
exit /b 0
:CreateVerifiedRestorePoint
set "RP_SESSION_VERIFIED=NO"
set "RP_SESSION_ID="
set "RP_SESSION_DESC="
set "RP_STATUS=MISSING"
set "RP_REASON=NO_RESULT_FILE"
set "RP_STAGE=BEFORE_EXECUTION"
set "RP_MESSAGE="
set "RP_TYPE="
set "RP_ID="
set "RP_DESC="
set "RP_RESULT=%LOGDIR%\WURA_RestoreResult_%RANDOM%_%RANDOM%.tmp"
set "RP_STDERR=%LOGDIR%\WURA_RestoreTrace_%RANDOM%_%RANDOM%.txt"
if not exist "%PS%" (
    echo [BLOCCATO] Windows PowerShell 5.1 non disponibile.
    call :Log "[RESTORE POINT] POWERSHELL_MISSING."
    exit /b 1
)
call :EnsureRestoreHelper
if errorlevel 1 (
    echo [BLOCCATO] Helper del punto di ripristino non integro/non disponibile.
    call :Log "[RESTORE POINT] HELPER_FAILED."
    exit /b 1
)
del /q "!RP_RESULT!" >nul 2>&1
echo [RIPRISTINO] Richiedo a Windows la creazione del punto: !RP_CONTEXT!.
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "!RP_HELPER!" -Action CREATE -Context "!RP_CONTEXT!" -ResultPath "!RP_RESULT!" >"!RP_STDERR!" 2>&1
set "RP_PS_RC=!ERRORLEVEL!"
if exist "!RP_RESULT!" (
    for /f "usebackq tokens=1,* delims==" %%A in ("!RP_RESULT!") do (
        if /I "%%A"=="STATUS" set "RP_STATUS=%%B"
        if /I "%%A"=="STAGE" set "RP_STAGE=%%B"
        if /I "%%A"=="REASON" set "RP_REASON=%%B"
        if /I "%%A"=="TYPE" set "RP_TYPE=%%B"
        if /I "%%A"=="MESSAGE" set "RP_MESSAGE=%%B"
        if /I "%%A"=="ID" set "RP_ID=%%B"
        if /I "%%A"=="DESC" set "RP_DESC=%%B"
    )
)
if "!RP_PS_RC!"=="0" if /I not "!RP_STATUS!"=="CREATED" set "RP_REASON=PROTOCOL_MISMATCH"
if not "!RP_PS_RC!"=="0" goto :CreateVerifiedRestorePoint_FAILED
if /I not "!RP_STATUS!"=="CREATED" goto :CreateVerifiedRestorePoint_FAILED
if not defined RP_ID (set "RP_REASON=MISSING_ID"& goto :CreateVerifiedRestorePoint_FAILED)
if not defined RP_DESC (set "RP_REASON=MISSING_DESCRIPTION"& goto :CreateVerifiedRestorePoint_FAILED)
set "RP_SESSION_ID=!RP_ID!"
set "RP_SESSION_DESC=!RP_DESC!"
call :VerifySessionRestorePoint
if errorlevel 1 (
    set "RP_REASON=SECONDARY_VERIFICATION_FAILED"
    goto :CreateVerifiedRestorePoint_FAILED
)
set "RP_SESSION_VERIFIED=YES"
echo [OK] Punto creato e verificato: !RP_SESSION_DESC!
echo      ID sequenza: !RP_SESSION_ID!
call :Log "[RESTORE POINT] CREATED VERIFIED Context=!RP_CONTEXT! ID=!RP_SESSION_ID! Desc=!RP_SESSION_DESC!."
exit /b 0
:CreateVerifiedRestorePoint_FAILED
set "RP_SESSION_VERIFIED=NO"
set "RP_SESSION_ID="
set "RP_SESSION_DESC="
call :ExplainRestoreFailure
echo [BLOCCATO] Punto NON verificato: reset non consentito.
echo Motivo: !RP_FRIENDLY!
echo Dettagli tecnici: !RP_REASON! - fase !RP_STAGE! - PowerShell RC=!RP_PS_RC!.
if defined RP_MESSAGE echo Errore Windows: !RP_MESSAGE!
if /I "!RP_REASON!"=="CHECKPOINT_FAILED" echo Verifica Protezione sistema con SystemPropertiesProtection.exe; controlla i servizi VSS senza forzarli.
echo Verifica i punti presenti con Get-ComputerRestorePoint, prima di riprovare.
call :Log "[RESTORE POINT] FAILED Context=!RP_CONTEXT! Reason=!RP_REASON! Stage=!RP_STAGE! PowerShellRC=!RP_PS_RC! Type=!RP_TYPE! Message=!RP_MESSAGE!."
if exist "!RP_STDERR!" for %%F in ("!RP_STDERR!") do if %%~zF GTR 0 call :Log "[RESTORE POINT] Trace disponibile in !RP_STDERR!."
exit /b 1
:VerifySessionRestorePoint
if not defined RP_SESSION_ID exit /b 1
if not defined RP_SESSION_DESC exit /b 1
call :EnsureRestoreHelper
if errorlevel 1 exit /b 1
set "RP_VERIFY_RESULT=%LOGDIR%\WURA_Verify_%RANDOM%_%RANDOM%.tmp"
set "RP_VERIFY_STDERR=%LOGDIR%\WURA_VerifyTrace_%RANDOM%_%RANDOM%.txt"
del /q "!RP_VERIFY_RESULT!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "!RP_HELPER!" -Action VERIFY -ResultPath "!RP_VERIFY_RESULT!" -ExpectedId "!RP_SESSION_ID!" -ExpectedDesc "!RP_SESSION_DESC!" >"!RP_VERIFY_STDERR!" 2>&1
set "RP_VRC=!ERRORLEVEL!"
set "RP_VERIFY_STATUS=MISSING"
if exist "!RP_VERIFY_RESULT!" for /f "usebackq tokens=1,* delims==" %%A in ("!RP_VERIFY_RESULT!") do if /I "%%A"=="STATUS" set "RP_VERIFY_STATUS=%%B"
if not "!RP_VRC!"=="0" exit /b 1
if /I not "!RP_VERIFY_STATUS!"=="VERIFIED" exit /b 1
exit /b 0

:ExplainRestoreFailure
set "RP_FRIENDLY=Non e' stato possibile verificare il punto di ripristino."
if /I "!RP_REASON!"=="PROTECTION_DISABLED" set "RP_FRIENDLY=Protezione sistema risulta disattivata. Attivala su C: e riprova."
if /I "!RP_REASON!"=="LIMIT_24H" set "RP_FRIENDLY=Windows ha rifiutato un nuovo punto per il limite di 24 ore."
if /I "!RP_REASON!"=="CHECKPOINT_FAILED" set "RP_FRIENDLY=Windows non ha confermato la creazione: controlla Protezione sistema e VSS."
if /I "!RP_REASON!"=="CREATION_NOT_VERIFIED" set "RP_FRIENDLY=La richiesta e' terminata senza errore, ma il punto non e' verificabile. Potrebbe esistere."
if /I "!RP_REASON!"=="SECONDARY_VERIFICATION_FAILED" set "RP_FRIENDLY=Punto rilevato inizialmente, ma non confermato dal secondo controllo."
if /I "!RP_REASON!"=="NO_RESULT_FILE" set "RP_FRIENDLY=Errore interno: PowerShell non ha consegnato il risultato al BAT. Il punto potrebbe esistere."
if /I "!RP_REASON!"=="PROTOCOL_MISMATCH" set "RP_FRIENDLY=Risposta PowerShell incompleta o inattesa. Verificare i punti esistenti."
if /I "!RP_REASON!"=="POINT_TOO_OLD_OR_INVALID" set "RP_FRIENDLY=Il punto disponibile e' troppo vecchio o ha una data non valida."
if /I "!RP_REASON!"=="POINT_NOT_FOUND" set "RP_FRIENDLY=Il punto selezionato non e' piu' presente nell'elenco Windows."
if /I "!RP_REASON!"=="READ_FAILED" set "RP_FRIENDLY=Non riesco a consultare i punti di ripristino di Windows."
if /I "!RP_REASON!"=="MISSING_ID" set "RP_FRIENDLY=Windows non ha restituito un identificativo verificabile."
if /I "!RP_REASON!"=="MISSING_DESCRIPTION" set "RP_FRIENDLY=Windows non ha restituito la descrizione per la verifica."
exit /b 0
:GetComponentHealthQuick
set "COMP_HEALTH=UNKNOWN"
set "COMP_RESTART_NEEDED=UNKNOWN"
set "COMP_RC=1"
del /q "%WORKFILE%" >nul 2>&1
if not exist "%PS%" (
    call :Log "[DISM CheckHealth] PowerShell non disponibile."
    exit /b 1
)
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try{$r=Repair-WindowsImage -Online -CheckHealth -NoRestart -ErrorAction Stop;if($null -eq $r){throw 'Nessun risultato DISM'};$state=[string]$r.ImageHealthState;$rv=if($null -eq $r.PSObject.Properties['RestartNeeded']){'UNKNOWN'}else{[string]$r.RestartNeeded};$restart=if($rv -eq 'True'){'YES'}elseif($rv -eq 'False'){'NO'}else{'UNKNOWN'};$a=New-Object 'System.Collections.Generic.List[string]';[void]$a.Add('HEALTH='+$state);[void]$a.Add('RESTART_NEEDED='+$restart);[IO.File]::WriteAllLines($env:WORKFILE,$a.ToArray(),[Text.Encoding]::ASCII);$r|Format-List Path,Online,ImageHealthState,RestartNeeded;exit 0}catch{Write-Host ('ERRORE DISM PowerShell: '+$_.Exception.Message);exit 1}"
set "COMP_RC=!ERRORLEVEL!"
call :ParseComponentHealthResult
set "COMP_RESULT_RC=!ERRORLEVEL!"
call :Log "[DISM CheckHealth] State=!COMP_HEALTH! Restart=!COMP_RESTART_NEEDED! RC=!COMP_RC! ParseRC=!COMP_RESULT_RC!"
exit /b !COMP_RESULT_RC!

:GetComponentHealthDeep
set "COMP_HEALTH=UNKNOWN"
set "COMP_RESTART_NEEDED=UNKNOWN"
set "COMP_RC=1"
del /q "%WORKFILE%" >nul 2>&1
if not exist "%PS%" (
    call :Log "[DISM ScanHealth] PowerShell non disponibile."
    exit /b 1
)
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try{$r=Repair-WindowsImage -Online -ScanHealth -NoRestart -ErrorAction Stop;if($null -eq $r){throw 'Nessun risultato DISM'};$state=[string]$r.ImageHealthState;$rv=if($null -eq $r.PSObject.Properties['RestartNeeded']){'UNKNOWN'}else{[string]$r.RestartNeeded};$restart=if($rv -eq 'True'){'YES'}elseif($rv -eq 'False'){'NO'}else{'UNKNOWN'};$a=New-Object 'System.Collections.Generic.List[string]';[void]$a.Add('HEALTH='+$state);[void]$a.Add('RESTART_NEEDED='+$restart);[IO.File]::WriteAllLines($env:WORKFILE,$a.ToArray(),[Text.Encoding]::ASCII);$r|Format-List Path,Online,ImageHealthState,RestartNeeded;exit 0}catch{Write-Host ('ERRORE DISM PowerShell: '+$_.Exception.Message);exit 1}"
set "COMP_RC=!ERRORLEVEL!"
call :ParseComponentHealthResult
set "COMP_RESULT_RC=!ERRORLEVEL!"
call :Log "[DISM ScanHealth] State=!COMP_HEALTH! Restart=!COMP_RESTART_NEEDED! RC=!COMP_RC! ParseRC=!COMP_RESULT_RC!"
exit /b !COMP_RESULT_RC!

:ParseComponentHealthResult
rem Strict two-line protocol, canonical ASCII CRLF. Never interpolate file contents in CMD.
set "COMP_HEALTH=UNKNOWN"
set "COMP_RESTART_NEEDED=UNKNOWN"
set "COMP_PARSE_VALID=YES"
set "COMP_PARSER_RC=1"
if not "!COMP_RC!"=="0" set "COMP_PARSE_VALID=NO"
if "!COMP_PARSE_VALID!"=="YES" if defined WORKFILE if exist "%PS%" (
    "%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$f=[IO.File]::Open($env:WORKFILE,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{if($f.Length -lt 1 -or $f.Length -gt 128){exit 1};$b=[byte[]]::new([int]$f.Length);if($f.Read($b,0,$b.Length) -ne $b.Length -or $f.ReadByte() -ne -1){exit 1}}finally{$f.Dispose()};$t=[Text.Encoding]::ASCII.GetString($b);$m=[regex]::Match($t,'\AHEALTH=(Healthy|Repairable|NonRepairable)\r\nRESTART_NEEDED=(YES|NO)\r\n\z');if(-not $m.Success){exit 1};$rc=10;if($m.Groups[1].Value -ceq 'Repairable'){$rc=12};if($m.Groups[1].Value -ceq 'NonRepairable'){$rc=14};if($m.Groups[2].Value -ceq 'YES'){$rc++};exit $rc}catch{exit 1}" >nul 2>&1
    set "COMP_PARSER_RC=!ERRORLEVEL!"
)
if defined WORKFILE del /q "%WORKFILE%" >nul 2>&1
if "!COMP_PARSER_RC!"=="10" set "COMP_HEALTH=HEALTHY"
if "!COMP_PARSER_RC!"=="11" set "COMP_HEALTH=HEALTHY"
if "!COMP_PARSER_RC!"=="12" set "COMP_HEALTH=REPAIRABLE"
if "!COMP_PARSER_RC!"=="13" set "COMP_HEALTH=REPAIRABLE"
if "!COMP_PARSER_RC!"=="14" set "COMP_HEALTH=NONREPAIRABLE"
if "!COMP_PARSER_RC!"=="15" set "COMP_HEALTH=NONREPAIRABLE"
for %%R in (10 12 14) do if "!COMP_PARSER_RC!"=="%%R" set "COMP_RESTART_NEEDED=NO"
for %%R in (11 13 15) do if "!COMP_PARSER_RC!"=="%%R" set "COMP_RESTART_NEEDED=YES"
if "!COMP_HEALTH!"=="UNKNOWN" set "COMP_PARSE_VALID=NO"
if "!COMP_RESTART_NEEDED!"=="UNKNOWN" set "COMP_PARSE_VALID=NO"
if not "!COMP_PARSE_VALID!"=="YES" (
    set "COMP_HEALTH=UNKNOWN"
    set "COMP_RESTART_NEEDED=UNKNOWN"
    exit /b 1
)
exit /b 0


:MakeTimestamp
set "TS_VALUE="
set "TS_PROBE=%WURA_WORKDIR%\WURA_Timestamp_%RANDOM%_%RANDOM%.tmp"
del /q "!TS_PROBE!" >nul 2>&1
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{[IO.File]::WriteAllText($env:TS_PROBE,(Get-Date -Format 'yyyyMMdd_HHmmss'),[Text.Encoding]::ASCII);exit 0}catch{exit 1}" >nul 2>&1
    if exist "!TS_PROBE!" set /p "TS_VALUE="<"!TS_PROBE!"
)
del /q "!TS_PROBE!" >nul 2>&1
if not defined TS_VALUE (
    set "TS_WMI="
    for /f "tokens=2 delims==" %%A in ('wmic os get localdatetime /value 2^>nul ^| find "="') do if not defined TS_WMI set "TS_WMI=%%A"
    if defined TS_WMI set "TS_VALUE=!TS_WMI:~0,8!_!TS_WMI:~8,6!"
)
if not defined TS_VALUE set "TS_VALUE=R%RANDOM%_%RANDOM%"
set "%~1=!TS_VALUE!"
exit /b 0
:GetRebootPending
set "PENDING_REBOOT=UNKNOWN"
set "PENDING_REBOOT_SOURCE=UNKNOWN"
set "PENDING_FILE_RENAME=UNKNOWN"
set "PENDING_FILE_RENAME_CLASS=UNKNOWN"
set "PENDING_FILE_RENAME_COUNT=0"
del /q "%REBOOTDETAILFILE%" >nul 2>&1
set "REBOOTPROBE=%WURA_WORKDIR%\WURA_RebootProbe_%RANDOM%_%RANDOM%.tmp"
del /q "!REBOOTPROBE!" >nul 2>&1

if not exist "%PS%" (
    rem Fallback fail-safe: senza PowerShell non possiamo interrogare WUA COM
    rem ne' classificare in modo affidabile PendingFileRenameOperations.
    set "PENDING_REBOOT=UNKNOWN"
    set "PENDING_REBOOT_SOURCE=POWERSHELL_UNAVAILABLE"
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending" >nul 2>&1 && (
        set "PENDING_REBOOT=YES"
        set "PENDING_REBOOT_SOURCE=CBS"
    )
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress" >nul 2>&1 && (
        set "PENDING_REBOOT=YES"
        set "PENDING_REBOOT_SOURCE=CBS"
    )
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending" >nul 2>&1 && (
        set "PENDING_REBOOT=YES"
        set "PENDING_REBOOT_SOURCE=CBS"
    )
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired" >nul 2>&1 && (
        set "PENDING_REBOOT=YES"
        if /I "!PENDING_REBOOT_SOURCE!"=="CBS" (set "PENDING_REBOOT_SOURCE=CBS+WU_REG") else (set "PENDING_REBOOT_SOURCE=WU_REG")
    )
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v PendingFileRenameOperations >nul 2>&1 && (
        set "PENDING_FILE_RENAME=YES"
        set "PENDING_FILE_RENAME_CLASS=UNKNOWN"
    )
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v PendingFileRenameOperations2 >nul 2>&1 && (
        set "PENDING_FILE_RENAME=YES"
        set "PENDING_FILE_RENAME_CLASS=UNKNOWN"
    )
    call :Log "[REBOOT] PowerShell assente. State=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! PFRO=!PENDING_FILE_RENAME!/!PENDING_FILE_RENAME_CLASS!."
    exit /b 1
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';$out=New-Object 'System.Collections.Generic.List[string]';$src=New-Object 'System.Collections.Generic.List[string]';$cbsRoot='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing';$cbsRP=Test-Path ($cbsRoot+'\RebootPending');$cbsRIP=Test-Path ($cbsRoot+'\RebootInProgress');$cbsPP=Test-Path ($cbsRoot+'\PackagesPending');if($cbsRP){[void]$src.Add('CBS_REBOOT_PENDING')};if($cbsRIP){[void]$src.Add('CBS_REBOOT_IN_PROGRESS')};if($cbsPP){[void]$src.Add('CBS_PACKAGES_PENDING')};$wuReq=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired';if($wuReq){[void]$src.Add('WU_REBOOT_REQUIRED')};$wuPending=$false;try{$pk='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\Pending';if(Test-Path $pk){$wuPending=@(Get-ChildItem $pk -ErrorAction Stop).Count -gt 0}}catch{$wuPending=$false};if($wuPending){[void]$src.Add('WU_SERVICES_PENDING')};$wua='UNKNOWN';try{$si=New-Object -ComObject Microsoft.Update.SystemInfo;$wua=if($si.RebootRequired){'YES'}else{'NO'}}catch{$wua='UNKNOWN'};if($wua -eq 'YES'){[void]$src.Add('WUA_COM')};$renamePending=$false;try{$a=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -Name ComputerName -ErrorAction Stop).ComputerName;$b=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name ComputerName -ErrorAction Stop).ComputerName;if($a -and $b -and $a -ne $b){$renamePending=$true}}catch{};if($renamePending){[void]$src.Add('COMPUTER_RENAME')};$domainJoin=$false;try{$n=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon' -ErrorAction Stop;if($null -ne $n.JoinDomain -or $null -ne $n.AvoidSpnSet){$domainJoin=$true}}catch{};if($domainJoin){[void]$src.Add('DOMAIN_JOIN')};$uev=$false;try{$v=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Updates' -Name UpdateExeVolatile -ErrorAction Stop).UpdateExeVolatile;if([int]$v -ne 0){$uev=$true}}catch{};if($uev){[void]$src.Add('UPDATE_EXE_VOLATILE')};$entries=New-Object 'System.Collections.Generic.List[string]';$pairInfo=New-Object 'System.Collections.Generic.List[string]';$rk=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop;try{foreach($vn in @('PendingFileRenameOperations','PendingFileRenameOperations2')){if($rk.GetValueNames() -notcontains $vn){continue};if($rk.GetValueKind($vn) -ne [Microsoft.Win32.RegistryValueKind]::MultiString){throw 'PFRO type invalid'};$raw=$rk.GetValue($vn);if($null -eq $raw){throw 'PFRO value unavailable'};$r=@($raw);$layout=if($r.Count -eq 0){'EMPTY'}elseif(($r.Count -band 1) -eq 0){'EVEN'}else{'ODD_OR_TRAILING_EMPTY'};[void]$pairInfo.Add($vn+': '+$layout+' RawSlots='+$r.Count);for($i=0;$i -lt $r.Count;$i++){$z=$r[$i];$role=if(($i -band 1) -eq 0){'SOURCE_SLOT'}else{'DEST_SLOT'};if($null -eq $z -or ([string]$z).Length -eq 0){[void]$pairInfo.Add($role+' '+$i+' EMPTY')}else{[void]$pairInfo.Add($role+' '+$i+' '+[string]$z)};if($null -ne $z -and ([string]$z).Trim().Length -gt 0){[void]$entries.Add([string]$z)}}}}finally{$rk.Dispose()};$pfro=if($entries.Count -gt 0){'YES'}else{'NO'};$pclass='NONE';if($entries.Count -gt 0){$win=$env:SystemRoot.TrimEnd('\').ToLowerInvariant();$sysDrive=$env:SystemDrive.ToLowerInvariant();$system=$false;$amb=$false;foreach($item in $entries){$n=[Environment]::ExpandEnvironmentVariables(([string]$item).Trim()).ToLowerInvariant();if($n.Contains($win+'\') -or $n.Contains('\systemroot\') -or $n.Contains('\device\') -or $n.Contains($sysDrive+'\boot\') -or $n.Contains($sysDrive+'\recovery\') -or $n.Contains('\program files\windowsapps\') -or $n.Contains('\programdata\microsoft\windows\') -or $n -match '\.sys($|\s)'){$system=$true}else{if($n -notmatch '[a-z]:\\' -and $n -notmatch '^\\\\'){$amb=$true}}};if($system){$pclass='SYSTEM'}elseif($amb){$pclass='UNKNOWN'}else{$pclass='GENERIC'}};$strong=($cbsRP -or $cbsRIP -or $cbsPP -or $wuReq -or $wuPending -or $wua -eq 'YES' -or $renamePending -or $domainJoin -or $uev);if($strong){$state='YES'}elseif($pclass -eq 'SYSTEM'){$state='YES';[void]$src.Add('PFRO_SYSTEM')}elseif($pclass -eq 'UNKNOWN'){$state='UNKNOWN';[void]$src.Add('PFRO_UNKNOWN')}elseif($wua -eq 'UNKNOWN'){$state='UNKNOWN';[void]$src.Add('WUA_UNKNOWN')}else{$state='NO'};$source=if($src.Count -gt 0){$src -join '+'}else{'NONE'};[void]$out.Add('STATE='+$state);[void]$out.Add('SOURCE='+$source);[void]$out.Add('WUA_COM='+$wua);[void]$out.Add('PFRO='+$pfro);[void]$out.Add('PFRO_CLASS='+$pclass);[void]$out.Add('PFRO_COUNT='+$entries.Count);[IO.File]::WriteAllLines($env:REBOOTPROBE,$out.ToArray(),[Text.Encoding]::ASCII);if($pairInfo.Count -gt 0){[IO.File]::WriteAllLines($env:REBOOTDETAILFILE,(@($pairInfo.ToArray())+@($entries.ToArray())),[Text.Encoding]::UTF8)}" >nul 2>&1
set "REBOOT_PROBE_CMD_RC=!ERRORLEVEL!"
if not "!REBOOT_PROBE_CMD_RC!"=="0" (
    del /q "!REBOOTPROBE!" >nul 2>&1
    set "PENDING_REBOOT=UNKNOWN"
    set "PENDING_REBOOT_SOURCE=PROBE_FAILED"
    call :Log "[REBOOT] Sonda PowerShell fallita RC=!REBOOT_PROBE_CMD_RC!."
    exit /b 1
)
if not exist "!REBOOTPROBE!" (
    set "PENDING_REBOOT=UNKNOWN"
    set "PENDING_REBOOT_SOURCE=PROBE_NO_OUTPUT"
    call :Log "[REBOOT] Sonda PowerShell senza output."
    exit /b 1
)
for /f "usebackq tokens=1,* delims==" %%A in ("!REBOOTPROBE!") do (
    if /I "%%A"=="STATE" set "PENDING_REBOOT=%%B"
    if /I "%%A"=="SOURCE" set "PENDING_REBOOT_SOURCE=%%B"
    if /I "%%A"=="PFRO" set "PENDING_FILE_RENAME=%%B"
    if /I "%%A"=="PFRO_CLASS" set "PENDING_FILE_RENAME_CLASS=%%B"
    if /I "%%A"=="PFRO_COUNT" set "PENDING_FILE_RENAME_COUNT=%%B"
)
del /q "!REBOOTPROBE!" >nul 2>&1
call :Log "[REBOOT] State=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE! PFRO=!PENDING_FILE_RENAME! Class=!PENDING_FILE_RENAME_CLASS! Count=!PENDING_FILE_RENAME_COUNT!."
if exist "%REBOOTDETAILFILE%" (
    >>"%LOG%" echo [REBOOT PFRO DETAILS BEGIN]
    call :AppendCapturedTextFileToLog "%REBOOTDETAILFILE%"
    >>"%LOG%" echo [REBOOT PFRO DETAILS END]
)
if /I "!PENDING_REBOOT!"=="UNKNOWN" exit /b 1
exit /b 0

:MakeResetStamp
set "RESETSTAMP_BASE="
set "WURA_CACHE_CLOCK="
call :MakeTimestamp RESETSTAMP_BASE
set "RESETSTAMP=!RESETSTAMP_BASE!_%RANDOM%"
call :RefreshCacheClock
exit /b !ERRORLEVEL!

:RefreshCacheClock
set "WURA_CACHE_CLOCK="
set "CLOCKFILE=%WURA_WORKDIR%\ClockAnchor.tmp"
del /q "!CLOCKFILE!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$u=[DateTime]::UtcNow.Ticks;$q=[Diagnostics.Stopwatch]::GetTimestamp();$f=[Diagnostics.Stopwatch]::Frequency;if($env:RESETSTAMP -notmatch '^[0-9]{8}_[0-9]{6}_[0-9]{1,5}$'){throw 'Invalid stamp'};[IO.File]::WriteAllText($env:CLOCKFILE,($u.ToString()+':'+$q.ToString()+':'+$f.ToString()),[Text.Encoding]::ASCII);exit 0}catch{exit 1}" 2>>"%LOG%"
if errorlevel 1 exit /b 1
if not exist "!CLOCKFILE!" exit /b 1
set /p "WURA_CACHE_CLOCK="<"!CLOCKFILE!"
del /q "!CLOCKFILE!" >nul 2>&1
if not defined WURA_CACHE_CLOCK exit /b 1
exit /b 0

:CaptureOneService
set "%~2=UNKNOWN"
call :ProbeServiceState "%~1"
if errorlevel 1 (
    call :Log "[SERVICE STATE %~1] Sonda CIM non disponibile."
    exit /b 1
)
if /I "!SVC_PROBE_STATE!"=="Running" (set "%~2=YES"& exit /b 0)
if /I "!SVC_PROBE_STATE!"=="Stopped" (set "%~2=NO"& exit /b 0)
call :Log "[SERVICE STATE %~1] Stato transitorio: !SVC_PROBE_STATE!."
exit /b 1
:ProbeServiceState
set "SVC_PROBE_STATE=UNKNOWN"
set "SVC_NAME=%~1"
set "SVC_PROBE_RESULT=%LOGDIR%\WURA_Service_%RANDOM%_%RANDOM%.tmp"
del /q "!SVC_PROBE_RESULT!" >nul 2>&1
if not exist "%PS%" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$s=Get-CimInstance Win32_Service -Filter ('Name='+[char]39+$env:SVC_NAME+[char]39) -ErrorAction Stop;if($null -eq $s){exit 2};[IO.File]::WriteAllText($env:SVC_PROBE_RESULT,[string]$s.State,[Text.Encoding]::ASCII);exit 0}catch{exit 1}" >nul 2>&1
set "SVC_PROBE_RC=!ERRORLEVEL!"
if not "!SVC_PROBE_RC!"=="0" exit /b 1
if not exist "!SVC_PROBE_RESULT!" exit /b 1
set /p "SVC_PROBE_STATE="<"!SVC_PROBE_RESULT!"
del /q "!SVC_PROBE_RESULT!" >nul 2>&1
if /I "!SVC_PROBE_STATE!"=="Running" exit /b 0
if /I "!SVC_PROBE_STATE!"=="Stopped" exit /b 0
exit /b 1
:CaptureConservativeServiceStates
set "ORIG_CRYPT_RUNNING=UNKNOWN"
set "BITS_WAS_RUNNING=UNKNOWN"
set "WUA_WAS_RUNNING=UNKNOWN"
set "ORIG_BITS_RUNNING=UNKNOWN"
set "ORIG_WUA_RUNNING=UNKNOWN"
set "CAPTURE_ERRORS=0"
call :CaptureOneService bits ORIG_BITS_RUNNING
if errorlevel 1 set /a CAPTURE_ERRORS+=1
call :CaptureOneService wuauserv ORIG_WUA_RUNNING
if errorlevel 1 set /a CAPTURE_ERRORS+=1
del /q "%WORKFILE%" >nul 2>&1
if !CAPTURE_ERRORS! GTR 0 (
    call :Log "[SERVIZI CONSERVATIVI] Stato iniziale non stabile/acquisibile. Errors=!CAPTURE_ERRORS!."
    exit /b 1
)
call :Log "[SERVIZI CONSERVATIVI] Stato iniziale bits=!ORIG_BITS_RUNNING! wuauserv=!ORIG_WUA_RUNNING!."
exit /b 0

:StopConservativeServices
call :StopOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 exit /b 1
call :StopOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 exit /b 1
exit /b 0

:RestoreConservativeServicesOriginal
set "RESTORE_ERRORS=0"
call :RestoreOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :RestoreOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :VerifyOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :VerifyOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
del /q "%WORKFILE%" >nul 2>&1
if !RESTORE_ERRORS! GTR 0 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :WriteMutationIntent SESSION SERVICES_VERIFIED
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :Log "[SERVICE RESTORE] RestoreConservativeServicesOriginal Verified=YES Stamp=!RESETSTAMP!."
exit /b 0

:CaptureUpdateServiceStates
set "BITS_WAS_RUNNING=UNKNOWN"
set "WUA_WAS_RUNNING=UNKNOWN"
set "ORIG_BITS_RUNNING=UNKNOWN"
set "ORIG_WUA_RUNNING=UNKNOWN"
set "ORIG_CRYPT_RUNNING=UNKNOWN"
set "CAPTURE_ERRORS=0"
call :CaptureOneService bits ORIG_BITS_RUNNING
if errorlevel 1 set /a CAPTURE_ERRORS+=1
call :CaptureOneService wuauserv ORIG_WUA_RUNNING
if errorlevel 1 set /a CAPTURE_ERRORS+=1
call :CaptureOneService cryptsvc ORIG_CRYPT_RUNNING
if errorlevel 1 set /a CAPTURE_ERRORS+=1
del /q "%WORKFILE%" >nul 2>&1
if !CAPTURE_ERRORS! GTR 0 (
    call :Log "[SERVIZI] Stato iniziale non stabile/acquisibile. Errors=!CAPTURE_ERRORS!."
    exit /b 1
)
call :Log "[SERVIZI] Stato iniziale bits=!ORIG_BITS_RUNNING! wuauserv=!ORIG_WUA_RUNNING! cryptsvc=!ORIG_CRYPT_RUNNING!."
exit /b 0

:WaitServiceStopped
set "WAIT_SERVICE=%~1"
set "WAIT_TARGET=Stopped"
call :WaitServiceAdaptive
exit /b !ERRORLEVEL!
:WaitServiceRunning
set "WAIT_SERVICE=%~1"
set "WAIT_TARGET=Running"
call :WaitServiceAdaptive
exit /b !ERRORLEVEL!
:WaitServiceAdaptive
set "WAIT_RC=1"
if not exist "%PS%" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$name=$env:WAIT_SERVICE;$target=$env:WAIT_TARGET;if($name -notin @('bits','wuauserv','cryptsvc') -or $target -notin @('Stopped','Running')){throw 'Invalid service/target'};$timer=[Diagnostics.Stopwatch]::StartNew();$last='';$lastState='';$lastCP=-1;$progress=0;$hits=0;$seenTarget=$false;while($timer.ElapsedMilliseconds -lt 90000){$r=@(Get-CimInstance Win32_Service -Filter ('Name='+[char]39+$name+[char]39) -OperationTimeoutSec 5 -ErrorAction Stop);if($r.Count -ne 1){throw 'Service query count'};$x=$r[0];$state=([string]$x.State -replace '\s','');$cp=[long]$x.CheckPoint;$wh=[long]$x.WaitHint;$ms=$timer.ElapsedMilliseconds;$key=$state+'/'+$x.ProcessId+'/'+$cp+'/'+$wh;if($key -ne $last){Write-Output ('[SERVICE WAIT] '+$name+' Target='+$target+' State='+$state+' PID='+$x.ProcessId+' CP='+$cp+' WH='+$wh+' ElapsedMs='+$ms);$last=$key};if($ms -ge 90000){break};if($state -eq $target){$hits++;$seenTarget=$true;if($hits -ge 2){Write-Output '[SERVICE WAIT] Result=STABLE';exit 0}}else{if($seenTarget){Write-Output '[SERVICE WAIT] Result=TARGET_LOST';exit 3};$hits=0};if($state -ne $lastState -or $cp -gt $lastCP){$progress=$ms;$lastState=$state;$lastCP=$cp};$pending=$state -in @('StopPending','StartPending','ContinuePending','PausePending');$limit=if($pending){[Math]::Min(60000,[Math]::Max(10000,$wh))}else{5000};if($state -ne $target -and ($ms-$progress) -ge $limit){if($pending){Write-Output ('[SERVICE WAIT] Result=NO_PROGRESS ElapsedMs='+$ms)}else{Write-Output ('[SERVICE WAIT] Result=OPPOSITE_OR_UNEXPECTED_STATE ElapsedMs='+$ms);exit 4};exit 2};Start-Sleep -Milliseconds 500};Write-Output ('[SERVICE WAIT] Result=TIMEOUT ElapsedMs='+$timer.ElapsedMilliseconds);exit 2}catch{Write-Output ('[SERVICE WAIT] Result=QUERY_ERROR '+$_.Exception.Message);exit 1}" >>"%LOG%" 2>&1
set "WAIT_RC=!ERRORLEVEL!"
if not "!WAIT_RC!"=="0" echo [AVVISO] Servizio !WAIT_SERVICE!: stato !WAIT_TARGET! non stabile o non verificato ^(RC=!WAIT_RC!^). Consultare il log.
exit /b !WAIT_RC!
:StopOneService
set "STOP_FAILURE_RC=1"
set "STOP_REQUEST_RC=NOT_SENT"
set "SOS_SERVICE=%~1"
set "SOS_WAS_RUNNING=%~2"
if /I "!SOS_WAS_RUNNING!"=="NO" (
    call :WaitServiceStopped "!SOS_SERVICE!"
    set "STOP_FAILURE_RC=!ERRORLEVEL!"
    if not "!STOP_FAILURE_RC!"=="0" (
        >>"%LOG%" echo [STOP !SOS_SERVICE!] Era STOPPED ma lo stato e' cambiato.
        exit /b 1
    )
    echo !SOS_SERVICE! era gia' arrestato.
    exit /b 0
)
if /I not "!SOS_WAS_RUNNING!"=="YES" exit /b 1
call :WriteMutationIntent !SOS_SERVICE! STOP_INTENT
if errorlevel 1 exit /b 1
echo Arresto !SOS_SERVICE!...
sc.exe stop "!SOS_SERVICE!" >"%WORKFILE%" 2>&1
set "SOS_RC=!ERRORLEVEL!"
set "STOP_REQUEST_RC=!SOS_RC!"
type "%WORKFILE%"
>>"%LOG%" echo [STOP !SOS_SERVICE!] SC_RC=!SOS_RC!
type "%WORKFILE%" >>"%LOG%"
call :WaitServiceStopped "!SOS_SERVICE!"
set "STOP_FAILURE_RC=!ERRORLEVEL!"
if not "!STOP_FAILURE_RC!"=="0" (
    >>"%LOG%" echo [STOP !SOS_SERVICE!] Stato STOPPED non raggiunto.
    exit /b 1
)
call :WriteMutationIntent !SOS_SERVICE! STOP_VERIFIED
if errorlevel 1 (set "STOP_FAILURE_RC=1"& set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
exit /b 0

:StopUpdateServices
set "ADV_STOP_FAILED_SERVICE=NONE"
set "ADV_STOP_FAILURE_RC=1"
set "ADV_STOP_REQUEST_RC=NOT_SENT"
call :StopOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 (
    set "ADV_STOP_FAILED_SERVICE=bits"
    set "ADV_STOP_FAILURE_RC=!STOP_FAILURE_RC!"
    set "ADV_STOP_REQUEST_RC=!STOP_REQUEST_RC!"
    del /q "%WORKFILE%" >nul 2>&1
    exit /b 1
)
call :StopOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 (
    set "ADV_STOP_FAILED_SERVICE=wuauserv"
    set "ADV_STOP_FAILURE_RC=!STOP_FAILURE_RC!"
    set "ADV_STOP_REQUEST_RC=!STOP_REQUEST_RC!"
    del /q "%WORKFILE%" >nul 2>&1
    exit /b 1
)
call :StopOneService cryptsvc "!ORIG_CRYPT_RUNNING!"
if errorlevel 1 (
    set "ADV_STOP_FAILED_SERVICE=cryptsvc"
    set "ADV_STOP_FAILURE_RC=!STOP_FAILURE_RC!"
    set "ADV_STOP_REQUEST_RC=!STOP_REQUEST_RC!"
    del /q "%WORKFILE%" >nul 2>&1
    exit /b 1
)
del /q "%WORKFILE%" >nul 2>&1
exit /b 0
:RestoreOneService
set "ROS_SERVICE=%~1"
set "ROS_WAS_RUNNING=%~2"
if /I "!ROS_WAS_RUNNING!"=="NO" (
    call :WaitServiceStopped "!ROS_SERVICE!"
    if errorlevel 1 (
        >>"%LOG%" echo [RESTORE !ROS_SERVICE!] Era STOPPED ma lo stato e' cambiato.
        exit /b 1
    )
    echo [OK] !ROS_SERVICE! gia' nello stato originale ^(STOPPED^).
    exit /b 0
)
if /I not "!ROS_WAS_RUNNING!"=="YES" exit /b 1
call :ProbeServiceState "!ROS_SERVICE!"
if errorlevel 1 (
    if /I "!SVC_PROBE_STATE!"=="Stop Pending" call :WaitServiceStopped "!ROS_SERVICE!"
    if /I "!SVC_PROBE_STATE!"=="Start Pending" call :WaitServiceRunning "!ROS_SERVICE!"
    call :ProbeServiceState "!ROS_SERVICE!"
)
if errorlevel 1 (
    call :Log "[RESTORE !ROS_SERVICE!] Impossibile leggere lo stato corrente."
    exit /b 1
)
if /I "!SVC_PROBE_STATE!"=="Running" (
    echo [OK] !ROS_SERVICE! gia' nello stato originale ^(RUNNING^).
    call :Log "[RESTORE !ROS_SERVICE!] Gia' RUNNING."
    exit /b 0
)
call :WriteMutationIntent !ROS_SERVICE! RESTORE_INTENT
if errorlevel 1 set "WURA_RECOVERY_REQUIRED=YES"
sc.exe start "!ROS_SERVICE!" >"%WORKFILE%" 2>&1
set "ROS_RC=!ERRORLEVEL!"
type "%WORKFILE%"
>>"%LOG%" echo [RESTORE !ROS_SERVICE!] SC_RC=!ROS_RC!
type "%WORKFILE%" >>"%LOG%"
call :WaitServiceRunning "!ROS_SERVICE!"
if errorlevel 1 (
    >>"%LOG%" echo [RESTORE !ROS_SERVICE!] Stato RUNNING non raggiunto.
    exit /b 1
)
call :WriteMutationIntent !ROS_SERVICE! RESTORE_VERIFIED
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
exit /b 0
:RestoreUpdateServicesOriginal
set "RESTORE_ERRORS=0"
call :RestoreOneService cryptsvc "!ORIG_CRYPT_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :RestoreOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :RestoreOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :VerifyOneService cryptsvc "!ORIG_CRYPT_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :VerifyOneService bits "!ORIG_BITS_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
call :VerifyOneService wuauserv "!ORIG_WUA_RUNNING!"
if errorlevel 1 set /a RESTORE_ERRORS+=1
del /q "%WORKFILE%" >nul 2>&1
if !RESTORE_ERRORS! GTR 0 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :WriteMutationIntent SESSION SERVICES_VERIFIED
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :Log "[SERVICE RESTORE] RestoreUpdateServicesOriginal Verified=YES Stamp=!RESETSTAMP!."
exit /b 0

:VerifyOneService
call :ProbeServiceState "%~1"
if errorlevel 1 exit /b 1
if /I "%~2"=="YES" if /I "!SVC_PROBE_STATE!"=="Running" exit /b 0
if /I "%~2"=="NO" if /I "!SVC_PROBE_STATE!"=="Stopped" exit /b 0
call :Log "[RESTORE FINAL %~1] Expected=%~2 Observed=!SVC_PROBE_STATE!."
exit /b 1

:RenameUpdateCachesConservative
set "CACHE_ADVANCED=NO"
set "CONS_SD_RENAMED=NO"
set "CONS_CR_RENAMED=NO"
set "CACHE_ROLLBACK=NOT_NEEDED"
call :RenameOneCache SD
set "SD_CACHE_RC=!ERRORLEVEL!"
set "CONS_SD_RENAMED=!CACHE_MOVED!"
if not "!SD_CACHE_RC!"=="0" exit /b 1
call :Log "[CACHE JOURNAL] CR SKIPPED_POLICY Scope=CONS Stamp=!RESETSTAMP!."
if /I "!CONS_SD_RENAMED!"=="YES" exit /b 2
exit /b 0

:RenameUpdateCaches
set "CACHE_ADVANCED=YES"
set "SD_RENAMED=NO"
set "CR_RENAMED=NO"
set "CACHE_ROLLBACK=NOT_NEEDED"
call :RenameOneCache SD
set "SD_CACHE_RC=!ERRORLEVEL!"
set "SD_RENAMED=!CACHE_MOVED!"
if not "!SD_CACHE_RC!"=="0" (
    if /I not "!SD_RENAMED!"=="NO" exit /b 2
    exit /b 1
)
call :RenameOneCache CR
set "CR_CACHE_RC=!ERRORLEVEL!"
set "CR_RENAMED=!CACHE_MOVED!"
if "!CR_CACHE_RC!"=="0" exit /b 0
rem Roll back SD only when CR is confirmed unchanged and SD backup is verified.
if /I not "!CR_RENAMED!"=="NO" (
    set "CACHE_ROLLBACK=NOT_SAFE"
    set "WURA_RECOVERY_REQUIRED=YES"
    exit /b 2
)
if /I not "!SD_RENAMED!"=="YES" exit /b 1
call :WaitServiceStopped bits
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
call :WaitServiceStopped wuauserv
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
set "CACHE_TAG=SD"
call :ObserveCachePaths
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
if /I not "!CACHE_PATH_STATE!"=="BACKUP_ONLY" goto :CACHE_ROLLBACK_FAILED
call :WaitServiceStopped cryptsvc
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
call :ObserveCachePaths
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
if /I not "!CACHE_PATH_STATE!"=="BACKUP_ONLY" goto :CACHE_ROLLBACK_FAILED
call :WriteMutationIntent SD ROLLBACK_INTENT
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
call :ConfirmStoppedSet ADV
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
call :CacheIdentityAction COMPENSATE >"%WORKFILE%" 2>&1
set "CACHE_ROLLBACK_RC=!ERRORLEVEL!"
type "%WORKFILE%" >>"%LOG%"
call :ObserveCachePaths
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
if not "!CACHE_ROLLBACK_RC!"=="0" goto :CACHE_ROLLBACK_FAILED
if /I not "!CACHE_PATH_STATE!"=="ORIGINAL_ONLY" goto :CACHE_ROLLBACK_FAILED
set "SD_RENAMED=NO"
call :WriteMutationIntent SD ROLLBACK_VERIFIED
if errorlevel 1 goto :CACHE_ROLLBACK_FAILED
set "CACHE_ROLLBACK=VERIFIED"
call :Log "[CACHE JOURNAL] SD ROLLBACK_VERIFIED Stamp=!RESETSTAMP!."
exit /b 1

:CACHE_ROLLBACK_FAILED
set "WURA_RECOVERY_REQUIRED=YES"
set "CACHE_ROLLBACK=ROLLBACK_FAILED"
set "CACHE_TAG=SD"
call :ObserveCachePaths
set "SD_RENAMED=UNKNOWN"
if not errorlevel 1 if /I "!CACHE_PATH_STATE!"=="BACKUP_ONLY" set "SD_RENAMED=YES"
if not errorlevel 1 if /I "!CACHE_PATH_STATE!"=="BOTH" set "SD_RENAMED=YES"
call :Log "[CACHE JOURNAL] SD ROLLBACK_FAILED Stamp=!RESETSTAMP! LastObserved=!CACHE_PATH_STATE!."
echo [PARZIALE] Rollback non verificato. Non sovrascrivere cartelle ricreate.
echo Conservare il backup SoftwareDistribution.WURA_!RESETSTAMP! e il log.
exit /b 2

:RenameOneCache
set "CACHE_TAG=%~1"
set "CACHE_MOVED=NO"
if /I not "!CACHE_ADVANCED!"=="YES" if /I not "!CACHE_ADVANCED!"=="NO" exit /b 1
if /I "!CACHE_TAG!"=="CR" if /I not "!CACHE_ADVANCED!"=="YES" exit /b 1
set "CACHE_NAME="
set "CACHE_PARENT="
if /I "!CACHE_TAG!"=="SD" (set "CACHE_NAME=SoftwareDistribution"&set "CACHE_PARENT=%SystemRoot%")
if /I "!CACHE_TAG!"=="CR" (set "CACHE_NAME=catroot2"&set "CACHE_PARENT=%SystemRoot%\System32")
if not defined CACHE_NAME exit /b 1
call :ObserveCachePaths
if errorlevel 1 exit /b 1
if /I "!CACHE_PATH_STATE!"=="NEITHER" (
    call :Log "[CACHE JOURNAL] !CACHE_TAG! ABSENT Stamp=!RESETSTAMP!."
    exit /b 0
)
if /I not "!CACHE_PATH_STATE!"=="ORIGINAL_ONLY" exit /b 1
call :WaitServiceStopped bits
if errorlevel 1 exit /b 1
call :WaitServiceStopped wuauserv
if errorlevel 1 exit /b 1
if /I "!CACHE_ADVANCED!"=="YES" (
    call :WaitServiceStopped cryptsvc
    if errorlevel 1 exit /b 1
)
call :ObserveCachePaths
if errorlevel 1 exit /b 1
if /I not "!CACHE_PATH_STATE!"=="ORIGINAL_ONLY" exit /b 1
call :WriteMutationIntent !CACHE_TAG! RENAME_INTENT
if errorlevel 1 exit /b 1
set "CACHE_GATE=CONS"
if /I "!CACHE_ADVANCED!"=="YES" set "CACHE_GATE=ADV"
call :ConfirmStoppedSet !CACHE_GATE!
if errorlevel 1 (
    call :WriteMutationIntent !CACHE_TAG! RENAME_NOT_ATTEMPTED
    if errorlevel 1 set "WURA_RECOVERY_REQUIRED=YES"
    exit /b 1
)
call :CacheIdentityAction RENAME >"%WORKFILE%" 2>&1
set "CACHE_RENAME_RC=!ERRORLEVEL!"
type "%WORKFILE%" >>"%LOG%"
call :ObserveCachePaths
if errorlevel 1 (
    set "CACHE_MOVED=UNKNOWN"
    set "WURA_RECOVERY_REQUIRED=YES"
    exit /b 1
)
set "CACHE_MOVED=UNKNOWN"
if "!CACHE_RENAME_RC!"=="0" if /I "!CACHE_PATH_STATE!"=="BACKUP_ONLY" set "CACHE_MOVED=YES"
if "!CACHE_RENAME_RC!"=="1" if /I "!CACHE_PATH_STATE!"=="ORIGINAL_ONLY" set "CACHE_MOVED=NO"
if /I "!CACHE_MOVED!"=="UNKNOWN" set "WURA_RECOVERY_REQUIRED=YES"
if /I "!CACHE_MOVED!"=="YES" (
    call :WriteMutationIntent !CACHE_TAG! RENAME_VERIFIED
    if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
)
if /I "!CACHE_MOVED!"=="NO" (
    call :WriteMutationIntent !CACHE_TAG! RENAME_NOT_MOVED
    if errorlevel 1 set "WURA_RECOVERY_REQUIRED=YES"
)
call :Log "[CACHE JOURNAL] !CACHE_TAG! RenameRC=!CACHE_RENAME_RC! Observed=!CACHE_PATH_STATE! Moved=!CACHE_MOVED! Stamp=!RESETSTAMP!."
if not "!CACHE_RENAME_RC!"=="0" exit /b 1
if /I not "!CACHE_PATH_STATE!"=="BACKUP_ONLY" exit /b 1
echo [OK] !CACHE_NAME!.WURA_!RESETSTAMP!
exit /b 0

:CacheIdentityAction
set "WURA_CACHE_ACTION=%~1"
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$s=[IO.File]::ReadAllText($env:SELF,[Text.Encoding]::ASCII);$nl=[Environment]::NewLine;$a=$nl+':WURA_'+'CACHE_PAYLOAD'+$nl;$b=$nl+':WURA_'+'CACHE_PAYLOAD_END'+$nl;$i=$s.IndexOf($a,[StringComparison]::Ordinal);$j=$s.IndexOf($b,[StringComparison]::Ordinal);if($i -lt 0 -or $j -le $i){throw 'Cache payload markers'};$start=$i+$a.Length;$code=$s.Substring($start,$j-$start+$nl.Length);$sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($code)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()};if($actual -cne 'e96b9c67a30eb58501997cdc6ea1bab021c74d4c76b01e1aacf99a7882cb9807'){throw 'Cache payload SHA256 mismatch'};& ([ScriptBlock]::Create($code))}catch{Write-Host ('[CACHE LOADER] '+$_.Exception.Message);exit 1}"
exit /b !ERRORLEVEL!

:ConfirmStoppedSet
set "WURA_STOP_SET=%~1"
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{function TestCacheWindow([long]$u0,[long]$q0,[long]$f0,[long]$u1,[long]$q1,[long]$f1){if($u0 -le 0 -or $q0 -lt 0 -or $f0 -le 0 -or $f1 -ne $f0){return 'INVALID_CLOCK'};$wall=($u1-$u0)/10000000.0;$mono=($q1-$q0)/[double]$f0;if($wall -lt 0 -or $mono -lt 0){return 'CLOCK_REVERSED'};if($wall -ge 300 -or $mono -ge 300){return 'WINDOW_EXPIRED'};if([Math]::Abs($wall-$mono) -gt 15){return 'CLOCK_DIVERGENCE'};return 'FRESH'};function PendingRegistry{$cbs='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing';foreach($p in @(($cbs+'\RebootPending'),($cbs+'\RebootInProgress'),($cbs+'\PackagesPending'),'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){if(Test-Path -LiteralPath $p -ErrorAction Stop){return 'PENDING_SERVICING'}};$pk='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\Pending';if(Test-Path -LiteralPath $pk -ErrorAction Stop){if(@(Get-ChildItem -LiteralPath $pk -ErrorAction Stop).Count -gt 0){return 'PENDING_WU_SERVICES'}};$k=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop;try{foreach($n in @('PendingFileRenameOperations','PendingFileRenameOperations2')){if($k.GetValueNames() -contains $n){if($k.GetValueKind($n) -ne [Microsoft.Win32.RegistryValueKind]::MultiString){return 'PFRO_INVALID'};$v=$k.GetValue($n);if($null -eq $v){return 'PFRO_INVALID'};if(@($v | Where-Object{([string]$_).Length -gt 0}).Count -gt 0){return 'PFRO_PENDING'}}}}finally{$k.Dispose()};return 'CLEAR'};if($env:WURA_CACHE_CLOCK -notmatch '^([0-9]{1,20}):([0-9]{1,20}):([0-9]{1,20})$'){throw 'Clock anchor missing or invalid'};$u0=[long]$Matches[1];$q0=[long]$Matches[2];$f0=[long]$Matches[3];function Fresh{TestCacheWindow $u0 $q0 $f0 ([DateTime]::UtcNow.Ticks) ([Diagnostics.Stopwatch]::GetTimestamp()) ([Diagnostics.Stopwatch]::Frequency)};$t=Fresh;if($t -ne 'FRESH'){throw $t};$rboot=PendingRegistry;if($rboot -ne 'CLEAR'){throw $rboot};$names=@('bits','wuauserv');if($env:WURA_STOP_SET -eq 'ADV'){$names+='cryptsvc'}elseif($env:WURA_STOP_SET -ne 'CONS'){throw 'Invalid scope'};$rows=@(Get-CimInstance Win32_Service -Filter ('Name='+[char]39+'bits'+[char]39+' OR Name='+[char]39+'wuauserv'+[char]39+' OR Name='+[char]39+'cryptsvc'+[char]39) -OperationTimeoutSec 5 -ErrorAction Stop);foreach($n in $names){$r=@($rows|Where-Object{$_.Name -eq $n});if($r.Count -ne 1 -or $r[0].State -ne 'Stopped'){Write-Output ('[SERVICE GATE] Not stopped: '+$n);exit 1}};$t=Fresh;if($t -ne 'FRESH'){throw $t};Write-Output '[SERVICE GATE] Required services stopped, registry clear, clock fresh';exit 0}catch{Write-Output ('[SERVICE GATE] '+$_.Exception.Message);exit 1}" >>"%LOG%" 2>&1
exit /b !ERRORLEVEL!

:ObserveCachePaths
set "CACHE_PATH_STATE=UNKNOWN"
if not exist "%PS%" exit /b 1
set "CACHE_OBS=%WURA_WORKDIR%\WURA_CacheObs_%RANDOM%_%RANDOM%.tmp"
del /q "!CACHE_OBS!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{if($env:RESETSTAMP -notmatch '^[0-9_]+$'){throw 'stamp'};$p=switch($env:CACHE_TAG){'SD'{$env:SystemRoot+'\SoftwareDistribution'};'CR'{$env:SystemRoot+'\System32\catroot2'};default{throw 'tag'}};function ExistsSafe($q){try{$a=[IO.File]::GetAttributes($q)}catch [IO.FileNotFoundException]{return $false}catch [IO.DirectoryNotFoundException]{return $false};if(($a -band [IO.FileAttributes]::ReparsePoint) -or -not ($a -band [IO.FileAttributes]::Directory)){throw 'unsafe'};return $true};$parent=[IO.Directory]::GetParent($p);while($null -ne $parent){if(-not (ExistsSafe $parent.FullName)){throw 'parent'};$parent=$parent.Parent};$a=ExistsSafe $p;$b=ExistsSafe ($p+'.WURA_'+$env:RESETSTAMP);if($a -and $b){'BOTH'}elseif($a){'ORIGINAL_ONLY'}elseif($b){'BACKUP_ONLY'}else{'NEITHER'};exit 0}catch{exit 1}" >"!CACHE_OBS!" 2>>"%LOG%"
set "CACHE_OBS_RC=!ERRORLEVEL!"
if "!CACHE_OBS_RC!"=="0" if exist "!CACHE_OBS!" set /p "CACHE_PATH_STATE="<"!CACHE_OBS!"
del /q "!CACHE_OBS!" >nul 2>&1
if not "!CACHE_OBS_RC!"=="0" exit /b 1
for %%S in (BOTH ORIGINAL_ONLY BACKUP_ONLY NEITHER) do if /I "!CACHE_PATH_STATE!"=="%%S" exit /b 0
exit /b 1

:SMART_CLEANUP_MENU
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" goto :MENU
cls
echo ================================================================
echo          PULIZIA INTELLIGENTE SPAZIO - v0.3.11
echo ================================================================
echo.
echo Analizza prima di cancellare. Nessun file personale viene
echo eliminato automaticamente.
echo.
echo   [1] Analizza spazio recuperabile ^(sola lettura^)
echo   [2] Pulizia intelligente consigliata
echo   [3] TEMP sicuri ^(oltre 72 ore^)
echo   [4] Cache download Windows Update
echo   [5] Cache Ottimizzazione recapito
echo   [6] Cache grafica DirectX
echo   [7] Rapporti errori / dump Windows
echo   [8] Analizza / pulisci WinSxS con DISM
echo   [9] Apri File temporanei / Archiviazione Windows
echo   [0] Torna al menu principale
echo.
choice /C 1234567890 /N /M "Seleziona [0-9]: "
if !ERRORLEVEL! LSS 1 goto :SMART_CLEANUP_MENU
if !ERRORLEVEL! GTR 10 goto :SMART_CLEANUP_MENU
if errorlevel 10 goto :MENU
if errorlevel 9 goto :OPEN_STORAGE_CLEANUP
if errorlevel 8 goto :CLEAN_COMPONENT_STORE
if errorlevel 7 goto :CLEAN_ERROR_REPORTS
if errorlevel 6 goto :CLEAN_DX_CACHE
if errorlevel 5 goto :CLEAN_DO_CACHE
if errorlevel 4 goto :CLEAN_WU_DOWNLOAD_CACHE
if errorlevel 3 goto :CLEAN_TEMP
if errorlevel 2 goto :SMART_CLEAN_RECOMMENDED
if errorlevel 1 goto :ANALYZE_CLEANUP
:ANALYZE_CLEANUP
cls
echo ================================================================
echo                ANALISI SPAZIO RECUPERABILE
echo ================================================================
echo.
echo Nessun file viene eliminato.
echo.
call :CollectCleanupState
call :ShowCleanupState
echo.
pause
goto :SMART_CLEANUP_MENU


:CollectCleanupState
set "CLEAN_HELPER_OK=NO"
if /I not "%~1"=="GUARDS" (
    call :EnsureCleanupHelper
    if not errorlevel 1 set "CLEAN_HELPER_OK=YES"
)
if /I not "%~1"=="GUARDS" (
    set "CLEAN_FREE_BEFORE=UNKNOWN"
    for %%K in (MB CANDIDATE_BYTES CANDIDATE_MB EXCLUDED_MB REPARSE_SKIPPED) do set "TEMP_USER_%%K=UNKNOWN"
    for %%K in (MB CANDIDATE_BYTES CANDIDATE_MB EXCLUDED_MB REPARSE_SKIPPED) do set "TEMP_WIN_%%K=UNKNOWN"
    set "WU_CACHE_MB=UNKNOWN"
    for %%K in (MB CANDIDATE_BYTES CANDIDATE_MB EXCLUDED_MB REPARSE_SKIPPED) do set "DX_CACHE_%%K=UNKNOWN"
    set "THUMB_CACHE_MB=UNKNOWN"
    for %%K in (MB CANDIDATE_BYTES CANDIDATE_MB EXCLUDED_MB REPARSE_SKIPPED) do set "WER_ARCHIVE_%%K=UNKNOWN"
    for %%K in (MB CANDIDATE_BYTES CANDIDATE_MB EXCLUDED_MB REPARSE_SKIPPED) do set "WER_QUEUE_%%K=UNKNOWN"
    set "MINIDUMP_MB=UNKNOWN"
    set "MEMORY_DMP_MB=UNKNOWN"
)
set "DO_CACHE_MB=UNKNOWN"
set "BITS_ACTIVE=UNKNOWN"
set "DO_ACTIVE=UNKNOWN"
set "CLEAN_REBOOT_PENDING=UNKNOWN"
set "CLEAN_PENDING_FILE_RENAME=UNKNOWN"
set "CLEAN_PENDING_FILE_RENAME_CLASS=UNKNOWN"
set "CLEAN_PENDING_FILE_RENAME_COUNT=0"
set "CLEAN_COMP_HEALTH=UNKNOWN"
set "DO_CMD_AVAILABLE=NO"
set "PS_CLEAN_OK=NO"
set "WINDOWS_OLD=NO"
if /I not "%~1"=="GUARDS" if /I "!CLEAN_HELPER_OK!"=="YES" (
    for /f "usebackq delims=" %%A in (`cscript //nologo "%CLEAN_HELPER%" diskfreegb1 "%SystemDrive%\" 2^>nul`) do set "CLEAN_FREE_BEFORE=%%A"
    call :EstimateAgeClean TEMP_USER TEMP_USER
    call :EstimateAgeClean TEMP_WIN TEMP_WIN
    for /f "usebackq delims=" %%A in (`cscript //nologo "%CLEAN_HELPER%" sizemb1 "%SystemRoot%\SoftwareDistribution\Download" 2^>nul`) do set "WU_CACHE_MB=%%A"
    call :EstimateAgeClean DIRECTX DX_CACHE
    for /f "usebackq delims=" %%A in (`cscript //nologo "%CLEAN_HELPER%" extmb1 "%LOCALAPPDATA%\Microsoft\Windows\Explorer" db 2^>nul`) do set "THUMB_CACHE_MB=%%A"
    call :EstimateAgeClean WER_ARCHIVE WER_ARCHIVE
    call :EstimateAgeClean WER_QUEUE WER_QUEUE
    for /f "usebackq delims=" %%A in (`cscript //nologo "%CLEAN_HELPER%" sizemb1 "%SystemRoot%\Minidump" 2^>nul`) do set "MINIDUMP_MB=%%A"
    for /f "usebackq delims=" %%A in (`cscript //nologo "%CLEAN_HELPER%" filemb1 "%SystemRoot%\MEMORY.DMP" 2^>nul`) do set "MEMORY_DMP_MB=%%A"
)
call :GetRebootPending
set "CLEAN_REBOOT_PENDING=!PENDING_REBOOT!"
set "CLEAN_PENDING_FILE_RENAME=!PENDING_FILE_RENAME!"
set "CLEAN_PENDING_FILE_RENAME_CLASS=!PENDING_FILE_RENAME_CLASS!"
set "CLEAN_PENDING_FILE_RENAME_COUNT=!PENDING_FILE_RENAME_COUNT!"
if exist "%SystemDrive%\Windows.old\" set "WINDOWS_OLD=YES"
"%PS%" -NoProfile -Command "Write-Output WURA_PS_OK" >"%WURA_WORKDIR%\WURA_ps_test.tmp" 2>nul
findstr /C:"WURA_PS_OK" "%WURA_WORKDIR%\WURA_ps_test.tmp" >nul 2>&1
if not errorlevel 1 set "PS_CLEAN_OK=YES"
del /q "%WURA_WORKDIR%\WURA_ps_test.tmp" >nul 2>&1
if /I "!PS_CLEAN_OK!"=="YES" call :CollectCleanupPowerShellState
exit /b 0

:CollectCleanupPowerShellState
rem v0.3.9: complex PowerShell is executed directly and captured to files.
rem This avoids CMD/FOR parsing of quotes, pipes and parentheses.

set "BITS_PROBE=%WURA_WORKDIR%\WURA_BitsProbe_%RANDOM%_%RANDOM%.tmp"
del /q "%BITS_PROBE%" >nul 2>&1
"%PS%" -NoProfile -Command "try{Import-Module BitsTransfer -ErrorAction Stop;$j=@(Get-BitsTransfer -AllUsers -ErrorAction Stop);if($j.Count -gt 0){'YES'}else{'NO'}}catch{'UNKNOWN'}" >"%BITS_PROBE%" 2>nul
if exist "%BITS_PROBE%" set /p "BITS_ACTIVE="<"%BITS_PROBE%"
del /q "%BITS_PROBE%" >nul 2>&1
if not defined BITS_ACTIVE set "BITS_ACTIVE=UNKNOWN"

set "DO_PROBE=%WURA_WORKDIR%\WURA_DOProbe_%RANDOM%_%RANDOM%.tmp"
del /q "%DO_PROBE%" >nul 2>&1
"%PS%" -NoProfile -Command "try{if(Get-Command Get-DeliveryOptimizationStatus -ErrorAction SilentlyContinue){$d=@(Get-DeliveryOptimizationStatus -AsObject -ErrorAction Stop);if($d.Count -eq 0){'CACHE_MB=UNKNOWN'}else{$z=[decimal]0;$valid=$true;foreach($x in $d){$prop=$x.PSObject.Properties['FileSizeInCache'];if($null -eq $prop -or $null -eq $prop.Value -or [string]$prop.Value -notmatch '^[0-9]+$'){$valid=$false;break};$z+=[decimal]$prop.Value};if($valid){'CACHE_MB='+([math]::Round($z/1MB,1)).ToString([Globalization.CultureInfo]::InvariantCulture)}else{'CACHE_MB=UNKNOWN'}};$busy=@($d|Where-Object {$_.Status -in @('Downloading','Paused','Caching')});$uncertain=@($d|Where-Object {$_.Status -notin @('Downloading','Paused','Caching','Complete')});if($busy.Count -gt 0){'ACTIVE=YES'}elseif($uncertain.Count -gt 0){'ACTIVE=UNKNOWN'}else{'ACTIVE=NO'}}else{'CACHE_MB=UNKNOWN';'ACTIVE=UNKNOWN'}}catch{'CACHE_MB=UNKNOWN';'ACTIVE=UNKNOWN'}" >"%DO_PROBE%" 2>nul
if exist "%DO_PROBE%" for /f "usebackq tokens=1,* delims==" %%A in ("%DO_PROBE%") do if /I "%%A"=="CACHE_MB" set "DO_CACHE_MB=%%B"
if exist "%DO_PROBE%" for /f "usebackq tokens=1,* delims==" %%A in ("%DO_PROBE%") do if /I "%%A"=="ACTIVE" set "DO_ACTIVE=%%B"
del /q "%DO_PROBE%" >nul 2>&1

"%PS%" -NoProfile -Command "if(Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue){exit 0}else{exit 1}" >nul 2>&1
if not errorlevel 1 set "DO_CMD_AVAILABLE=YES"

set "COMP_PROBE=%WURA_WORKDIR%\WURA_CompProbe_%RANDOM%_%RANDOM%.tmp"
del /q "%COMP_PROBE%" >nul 2>&1
"%PS%" -NoProfile -Command "try{$r=Repair-WindowsImage -Online -CheckHealth -NoRestart -ErrorAction Stop;[string]$r.ImageHealthState}catch{'UNKNOWN'}" >"%COMP_PROBE%" 2>nul
if exist "%COMP_PROBE%" set /p "CLEAN_COMP_HEALTH="<"%COMP_PROBE%"
del /q "%COMP_PROBE%" >nul 2>&1
if not defined CLEAN_COMP_HEALTH set "CLEAN_COMP_HEALTH=UNKNOWN"
exit /b 0
:ShowCleanupState
echo ------------------------------------------------
echo SPAZIO E CACHE
echo ------------------------------------------------
echo Helper indipendente da PowerShell     : !CLEAN_HELPER_OK!
echo PowerShell disponibile                : !PS_CLEAN_OK!
echo Spazio libero su %SystemDrive%               : !CLEAN_FREE_BEFORE! GB
call :ShowAgeEstimate "TEMP utente" TEMP_USER
call :ShowAgeEstimate "TEMP Windows" TEMP_WIN
echo Cache download Windows Update         : !WU_CACHE_MB! MB
call :ShowAgeEstimate "Cache DirectX shader" DX_CACHE
echo Cache miniature Explorer              : !THUMB_CACHE_MB! MB
call :ShowAgeEstimate "WER archivio errori" WER_ARCHIVE
call :ShowAgeEstimate "WER coda errori" WER_QUEUE
echo Minidump                              : !MINIDUMP_MB! MB
echo MEMORY.DMP                            : !MEMORY_DMP_MB! MB
echo Cache Ottimizzazione recapito         : !DO_CACHE_MB! MB
echo Windows.old presente                  : !WINDOWS_OLD!
echo.
echo ------------------------------------------------
echo SICUREZZA OPERAZIONI
echo ------------------------------------------------
echo Riavvio sistema/servicing                 : !CLEAN_REBOOT_PENDING!
echo File pending al reboot                : !CLEAN_PENDING_FILE_RENAME! ^(!CLEAN_PENDING_FILE_RENAME_COUNT! voci, !CLEAN_PENDING_FILE_RENAME_CLASS!^)
echo Trasferimenti BITS attivi             : !BITS_ACTIVE!
echo Delivery Optimization attiva/pausa    : !DO_ACTIVE!
echo Component Store                       : !CLEAN_COMP_HEALTH!
echo.
echo ------------------------------------------------
echo SMART RECOMMENDATION
echo ------------------------------------------------
echo Le stime per eta indicano dimensioni logiche e possono cambiare prima della pulizia.
call :RecommendSingle "Cache Windows Update" "!WU_CACHE_MB!" 500
if /I "!DO_CACHE_MB!"=="UNKNOWN" (echo [INFO] Delivery Optimization: dimensione non disponibile.) else (call :RecommendSingle "Delivery Optimization" "!DO_CACHE_MB!" 100)
if /I "!CLEAN_REBOOT_PENDING!"=="YES" echo [BLOCCO] Cache Windows Update: riavvio WU/servicing pendente.
if /I "!CLEAN_REBOOT_PENDING!"=="UNKNOWN" echo [BLOCCO] Cache Windows Update: stato riavvio WU/servicing non determinabile.
if /I not "!CLEAN_PENDING_FILE_RENAME!"=="NO" echo [BLOCCO] Cache Windows Update: operazioni file al riavvio presenti o non verificabili.
if /I not "!BITS_ACTIVE!"=="NO" echo [BLOCCO] Cache Windows Update: stato/job BITS non sicuro ^(!BITS_ACTIVE!^).
if /I not "!DO_ACTIVE!"=="NO" echo [BLOCCO] Cache Windows Update: Delivery Optimization non sicura ^(!DO_ACTIVE!^).
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCO] WinSxS: riavvio pendente o stato non determinabile.
) else if /I "!CLEAN_COMP_HEALTH!"=="Repairable" (
    echo [VERIFICA] WinSxS: CheckHealth segnala REPAIRABLE.
    echo            Il menu [8] confermera' con ScanHealth prima di bloccare.
) else if /I "!CLEAN_COMP_HEALTH!"=="Healthy" (
    echo [INFO] WinSxS: CheckHealth sano; il menu [8] ripetera' i controlli.
) else (
    echo [VERIFICA] WinSxS: stato rapido non conclusivo.
    echo            Il menu [8] tentera' ScanHealth prima di decidere.
)
if /I "!WINDOWS_OLD!"=="YES" (
    echo [MANUALE] Windows.old presente: gestirlo da Archiviazione Windows.
)
echo.
echo NON vengono mai puliti automaticamente:
echo   - Download utente e documenti personali;
echo   - Cestino;
echo   - Windows.old / installazioni precedenti;
echo   - MEMORY.DMP e Minidump;
echo   - cache miniature Explorer;
echo   - DriverStore, Prefetch, Registry, Event Log;
echo   - WinSxS manualmente o DISM /ResetBase.
exit /b 0
:SMART_CLEAN_RECOMMENDED
cls
echo ================================================================
echo             PULIZIA INTELLIGENTE CONSIGLIATA
echo ================================================================
echo.
call :CollectCleanupState
call :ShowCleanupState
echo.
echo Automatico per TEMP e DirectX da almeno 100 MB candidati, e Delivery
echo Optimization quando disponibile. Cache Windows Update chiede sempre.
echo WER, dump, miniature e WinSxS non sono automatici.
echo.
choice /C SN /N /M "Procedere con la pulizia sicura? [S=Si, N=No]: "
set "SMART_CHOICE=!ERRORLEVEL!"
for %%K in (TEMP DIRECTX DO WU) do set "SMART_%%K=SKIPPED"
if "!SMART_CHOICE!"=="2" (
    for %%K in (TEMP DIRECTX DO WU) do set "SMART_%%K=CANCELLED"
    goto :SMART_CLEAN_SUMMARY
)
if not "!SMART_CHOICE!"=="1" (
    for %%K in (TEMP DIRECTX DO WU) do set "SMART_%%K=INDETERMINATE"
    goto :SMART_CLEAN_SUMMARY
)
call :ReadSystemFreeSpace SMART_FREE_START
call :SmartTempAuto
set "SMART_ERROR=!ERRORLEVEL!"
set "SMART_TEMP=!CLEAN_STATUS!"
if not "!SMART_ERROR!"=="0" goto :SMART_CLEAN_SUMMARY
call :SmartDXAuto
set "SMART_ERROR=!ERRORLEVEL!"
set "SMART_DIRECTX=!CLEAN_STATUS!"
if not "!SMART_ERROR!"=="0" goto :SMART_CLEAN_SUMMARY
call :SmartDOAuto
set "SMART_ERROR=!ERRORLEVEL!"
set "SMART_DO=!CLEAN_STATUS!"
if not "!SMART_ERROR!"=="0" goto :SMART_CLEAN_SUMMARY
call :SmartWUAuto
set "SMART_WU=!CLEAN_STATUS!"

:SMART_CLEAN_SUMMARY
echo.
echo TEMP: !SMART_TEMP!
echo DirectX: !SMART_DIRECTX!
echo Delivery Optimization: !SMART_DO!
echo Cache Windows Update: !SMART_WU!
call :Log "[SMART CLEANUP] TEMP=!SMART_TEMP! DirectX=!SMART_DIRECTX! DO=!SMART_DO! WU=!SMART_WU!."
if "!SMART_CHOICE!"=="1" call :ShowSystemFreeChange "!SMART_FREE_START!"
echo.
pause
goto :SMART_CLEANUP_MENU

:SmartWUAuto
set "CLEAN_STATUS=BLOCKED"
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" exit /b 0
if /I not "!CLEAN_PENDING_FILE_RENAME!"=="NO" exit /b 0
if /I not "!BITS_ACTIVE!"=="NO" exit /b 0
if /I not "!DO_ACTIVE!"=="NO" exit /b 0
if /I "!WU_CACHE_MB!"=="UNKNOWN" (set "CLEAN_STATUS=INDETERMINATE"& exit /b 0)
set "CLEAN_STATUS=SKIPPED"
set "WU_CACHE_INT=0"
for /f "tokens=1 delims=." %%A in ("!WU_CACHE_MB!") do set /a WU_CACHE_INT=%%A 2>nul
if !WU_CACHE_INT! LSS 500 exit /b 0
echo Cache Windows Update: !WU_CACHE_MB! MB
choice /C SN /N /M "Pulire anche la cache download Windows Update? [S=Si, N=No]: "
if "!ERRORLEVEL!"=="2" (set "CLEAN_STATUS=CANCELLED"& exit /b 0)
if not "!ERRORLEVEL!"=="1" (set "CLEAN_STATUS=INDETERMINATE"& exit /b 1)
call :DoWUCacheClean
exit /b !ERRORLEVEL!

:SmartTempAuto
set "CLEAN_STATUS=INDETERMINATE"
if "!TEMP_USER_CANDIDATE_BYTES!"=="UNKNOWN" exit /b 0
if "!TEMP_WIN_CANDIDATE_BYTES!"=="UNKNOWN" exit /b 0
"%PS%" -NoProfile -NonInteractive -Command "if(([decimal]$env:TEMP_USER_CANDIDATE_BYTES+[decimal]$env:TEMP_WIN_CANDIDATE_BYTES) -ge 100MB){exit 10};exit 11" >nul 2>&1
if "!ERRORLEVEL!"=="11" (set "CLEAN_STATUS=SKIPPED"& exit /b 0)
if not "!ERRORLEVEL!"=="10" exit /b 1
call :DoTempClean
exit /b !ERRORLEVEL!

:SmartDOAuto
set "CLEAN_STATUS=BLOCKED"
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" exit /b 0
if /I not "!PS_CLEAN_OK!"=="YES" exit /b 0
if /I not "!DO_CMD_AVAILABLE!"=="YES" exit /b 0
if /I not "!BITS_ACTIVE!"=="NO" exit /b 0
if /I not "!DO_ACTIVE!"=="NO" exit /b 0
if /I "!DO_CACHE_MB!"=="UNKNOWN" (set "CLEAN_STATUS=INDETERMINATE"& exit /b 0)
set "CLEAN_STATUS=SKIPPED"
set "DOI=0"
for /f "tokens=1 delims=." %%A in ("!DO_CACHE_MB!") do set /a DOI=%%A 2>nul
if !DOI! LSS 100 exit /b 0
call :DoDOCacheClean
exit /b !ERRORLEVEL!

:CLEAN_TEMP
cls
echo ================================================================
echo                     PULIZIA TEMP SICURA
echo ================================================================
echo.
echo Elimina solo file oltre 72 ore da TEMP utente e Windows Temp.
echo Protegge eseguibili, componenti, installer e script potenzialmente attivi.
echo File in uso o non accessibili possono causare un esito parziale.
echo.
choice /C SN /N /M "Procedere? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :SMART_CLEANUP_MENU
call :ReadSystemFreeSpace TEMP_FREE_START
call :DoTempClean
call :ShowSystemFreeChange "!TEMP_FREE_START!"
echo.
pause
goto :SMART_CLEANUP_MENU
:DoTempClean
set "CLEAN_STATUS=FAILED"
call :EnsureCleanupHelper
if errorlevel 1 (
    echo [ERRORE] Helper pulizia non disponibile.
    exit /b 1
)
echo [TEMP] Utente...
call :RunAgeClean TEMP_USER
if errorlevel 1 (
    call :Log "[CLEAN TEMP] Status=!CLEAN_STATUS! Windows TEMP skipped."
    exit /b 1
)
set "TEMP_USER_DELETED=!CL_DELETED!"
echo [TEMP] Windows...
call :RunAgeClean TEMP_WIN
set "TEMP_WIN_RC=!ERRORLEVEL!"
if not "!TEMP_WIN_RC!"=="0" if not "!TEMP_USER_DELETED!"=="0" if not "!CLEAN_STATUS!"=="INDETERMINATE" set "CLEAN_STATUS=PARTIAL"
if "!CLEAN_STATUS!"=="SKIPPED" if not "!TEMP_USER_DELETED!"=="0" set "CLEAN_STATUS=SUCCESS"
echo [TEMP] Stato complessivo: !CLEAN_STATUS!
call :Log "[CLEAN TEMP] Status=!CLEAN_STATUS!."
exit /b !TEMP_WIN_RC!
:CLEAN_WU_DOWNLOAD_CACHE
cls
echo ================================================================
echo            CACHE DOWNLOAD WINDOWS UPDATE
echo ================================================================
echo.
call :CollectCleanupState
echo Dimensione cache : !WU_CACHE_MB! MB
echo Riavvio sistema/servicing: !CLEAN_REBOOT_PENDING!
echo BITS attivo      : !BITS_ACTIVE!
echo Delivery Opt.    : !DO_ACTIVE!
echo.
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCATO] Riavvio pendente o stato non determinabile.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!CLEAN_PENDING_FILE_RENAME!"=="NO" (
    echo [BLOCCATO] Operazioni file al riavvio presenti o non verificabili.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!BITS_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato BITS non sicuro: !BITS_ACTIVE!.
    echo La cache Windows Update non viene toccata.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!DO_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato Delivery Optimization non sicuro: !DO_ACTIVE!.
    echo La cache Windows Update non viene toccata.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
echo Viene cancellato SOLO il contenuto di:
echo   %SystemRoot%\SoftwareDistribution\Download
echo.
echo NON vengono toccati DataStore, cronologia, policy o catroot2.
echo Gli aggiornamenti necessari potranno essere riscaricati.
echo.
choice /C SN /N /M "Pulire la cache download Windows Update? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :SMART_CLEANUP_MENU
call :DoWUCacheClean
echo.
pause
goto :SMART_CLEANUP_MENU


:DoWUCacheClean
set "CLEAN_STATUS=BLOCKED"
call :CollectCleanupState GUARDS
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCATO] Riavvio pendente o stato non determinabile.
    call :Log "[CLEAN WU CACHE] Annullata: reboot=!CLEAN_REBOOT_PENDING!."
    exit /b 1
)
if /I not "!CLEAN_PENDING_FILE_RENAME!"=="NO" (echo [BLOCCATO] Operazioni file al riavvio presenti o non verificabili.& call :Log "[CLEAN WU CACHE] Status=BLOCKED PFROPending."& exit /b 1)
if /I not "!BITS_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato/job BITS non sicuro: !BITS_ACTIVE!.
    call :Log "[CLEAN WU CACHE] Annullata: BITS=!BITS_ACTIVE!."
    exit /b 1
)
if /I not "!DO_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato Delivery Optimization non sicuro: !DO_ACTIVE!.
    call :Log "[CLEAN WU CACHE] Annullata: DO=!DO_ACTIVE!."
    exit /b 1
)
set "WUA_WAS_RUNNING=UNKNOWN"
set "BITS_WAS_RUNNING=UNKNOWN"
call :CaptureOneService wuauserv WUA_WAS_RUNNING
if errorlevel 1 goto :WU_CACHE_STATE_FAILED
call :CaptureOneService bits BITS_WAS_RUNNING
if errorlevel 1 goto :WU_CACHE_STATE_FAILED
call :MakeResetStamp
if errorlevel 1 (call :Log "[CLEAN WU CACHE] Status=BLOCKED ClockAnchorFailed."& echo [BLOCCATO] Riferimento temporale non disponibile.& exit /b 1)
set "ORIG_BITS_RUNNING=UNKNOWN"
set "ORIG_WUA_RUNNING=UNKNOWN"
set "ORIG_CRYPT_RUNNING=UNKNOWN"
echo Arresto temporaneo dei servizi necessari...
call :StopOneService bits "!BITS_WAS_RUNNING!"
if errorlevel 1 goto :WU_CACHE_STOP_FAILED
call :StopOneService wuauserv "!WUA_WAS_RUNNING!"
if errorlevel 1 goto :WU_CACHE_STOP_FAILED
set "WU_HELPER_RC=NOT_RUN"
set "WU_HELPER_STARTED=NO"
set "WURESULT="
call :EnsureCleanupHelper
if errorlevel 1 goto :WU_CACHE_HELPER_FAILED
rem Il percorso WU deve essere una cache autorizzata e senza reparse point,
rem esattamente come TEMP, DirectX e WER. Verifica dopo lo stop servizi.
call :SetAgePolicy WU_DOWNLOAD
if errorlevel 1 (
    echo [BLOCCATO] Cache download non autorizzata o percorso reindirizzato.
    set "WU_HELPER_RC=UNSAFE_TARGET"
    goto :WU_CACHE_HELPER_FAILED
)
call :VerifyCleanupHelperHash
if errorlevel 1 (
    echo [BLOCCATO] Helper pulizia non integro prima della cancellazione.
    set "WU_HELPER_RC=INVALID_HELPER_HASH"
    goto :WU_CACHE_HELPER_FAILED
)
call :GetRebootPending
if errorlevel 1 (set "WU_HELPER_RC=REBOOT_UNKNOWN"& goto :WU_CACHE_HELPER_FAILED)
if /I not "!PENDING_REBOOT!"=="NO" (set "WU_HELPER_RC=REBOOT_PENDING"& goto :WU_CACHE_HELPER_FAILED)
rem Se Windows riavvia uno dei servizi durante i controlli, pulizia annullata.
call :WaitServiceStopped bits
if errorlevel 1 (
    set "WU_HELPER_RC=BITS_RESTARTED"
    goto :WU_CACHE_HELPER_FAILED
)
call :WaitServiceStopped wuauserv
if errorlevel 1 (
    set "WU_HELPER_RC=WUAUSERV_RESTARTED"
    goto :WU_CACHE_HELPER_FAILED
)
set "WURESULT=%WURA_WORKDIR%\WURA_WUCache_%RANDOM%_%RANDOM%.tmp"
del /q "%WURESULT%" >nul 2>&1
call :WriteMutationIntent WU_DOWNLOAD CLEAN_INTENT
if errorlevel 1 (set "WU_HELPER_RC=JOURNAL_FAILED"& goto :WU_CACHE_HELPER_FAILED)
call :ConfirmStoppedSet CONS
if errorlevel 1 (set "WU_HELPER_RC=SERVICE_GATE_FAILED"& goto :WU_CACHE_HELPER_FAILED)
set "WU_HELPER_STARTED=YES"
cscript //nologo "%CLEAN_HELPER%" cleanage "!WURA_CLEAN_PATH!" "!WURA_CLEAN_HOURS!" "!WURA_CLEAN_EXT!" >"%WURESULT%" 2>>"%LOG%"
set "WU_HELPER_RC=!ERRORLEVEL!"
call :ValidateCleanResult "!WURESULT!"
if errorlevel 1 (
    call :Log "[CLEAN WU CACHE] Invalid protocol; original HelperRC=!WU_HELPER_RC!."
    set "WU_HELPER_RC=INVALID_RESULT"
    goto :WU_CACHE_HELPER_FAILED
)
call :ClassifyCleanResult "!WU_HELPER_RC!"
call :WriteMutationIntent WU_DOWNLOAD CLEAN_RESULT_OBSERVED
if errorlevel 1 set "WURA_RECOVERY_REQUIRED=YES"
del /q "%WURESULT%" >nul 2>&1
call :RestoreWUCacheServices
set "WU_RESTORE_RC=!ERRORLEVEL!"
if not "!WU_RESTORE_RC!"=="0" set "CLEAN_STATUS=PARTIAL"
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" set "CLEAN_STATUS=INDETERMINATE"
echo Stato=!CLEAN_STATUS! DimLogicaRimossa=!CL_FREED_MB! MB Eliminati=!CL_DELETED! Falliti=!CL_FAILED!
if not "!WU_RESTORE_RC!"=="0" echo [AVVISO] Stato servizi non ripristinato completamente.
call :Log "[CLEAN WU CACHE] Status=!CLEAN_STATUS! Freed=!CL_FREED_MB!MB Deleted=!CL_DELETED! Failed=!CL_FAILED! HelperRC=!WU_HELPER_RC! RestoreRC=!WU_RESTORE_RC!."
if /I "!CLEAN_STATUS!"=="SKIPPED" exit /b 0
if /I not "!CLEAN_STATUS!"=="SUCCESS" exit /b 1
exit /b 0
:WU_CACHE_HELPER_FAILED
if defined WURESULT if exist "!WURESULT!" del /q "!WURESULT!" >nul 2>&1
echo [ERRORE] Helper pulizia cache Windows Update fallito o risultato non valido.
call :RestoreWUCacheServices
set "WU_HELPER_RESTORE_RC=!ERRORLEVEL!"
set "CLEAN_STATUS=FAILED"
if /I "!WU_HELPER_STARTED!"=="YES" (set "CLEAN_STATUS=INDETERMINATE"& set "WURA_RECOVERY_REQUIRED=YES")
if not "!WU_HELPER_RESTORE_RC!"=="0" if /I "!CLEAN_STATUS!"=="FAILED" set "CLEAN_STATUS=PARTIAL"
echo Stato=!CLEAN_STATUS! - non ripetere automaticamente.
call :Log "[CLEAN WU CACHE] Status=!CLEAN_STATUS! Helper fallito RC=!WU_HELPER_RC! RestoreRC=!WU_HELPER_RESTORE_RC!."
exit /b 1
:WU_CACHE_STATE_FAILED
echo [ERRORE] Stato iniziale dei servizi non stabile o non acquisibile.
echo La cache NON viene cancellata.
call :Log "[CLEAN WU CACHE] Annullata: stato servizi non acquisibile."
exit /b 1

:WU_CACHE_STOP_FAILED
echo [ERRORE] Impossibile arrestare in sicurezza i servizi necessari.
echo La cache NON viene cancellata.
call :RestoreWUCacheServices
set "WU_STOP_RESTORE_RC=!ERRORLEVEL!"
if not "!WU_STOP_RESTORE_RC!"=="0" set "CLEAN_STATUS=PARTIAL"
call :Log "[CLEAN WU CACHE] Servizi non arrestabili. RestoreRC=!WU_STOP_RESTORE_RC!."
exit /b 1
:RestoreWUCacheServices
set "WU_RESTORE_ERRORS=0"
call :RestoreOneService wuauserv "!WUA_WAS_RUNNING!"
if errorlevel 1 set /a WU_RESTORE_ERRORS+=1
call :RestoreOneService bits "!BITS_WAS_RUNNING!"
if errorlevel 1 set /a WU_RESTORE_ERRORS+=1
call :VerifyOneService wuauserv "!WUA_WAS_RUNNING!"
if errorlevel 1 set /a WU_RESTORE_ERRORS+=1
call :VerifyOneService bits "!BITS_WAS_RUNNING!"
if errorlevel 1 set /a WU_RESTORE_ERRORS+=1
del /q "%WORKFILE%" >nul 2>&1
if !WU_RESTORE_ERRORS! GTR 0 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :WriteMutationIntent SESSION SERVICES_VERIFIED
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& exit /b 1)
call :Log "[SERVICE RESTORE] RestoreWUCacheServices Verified=YES Stamp=!RESETSTAMP!."
exit /b 0

:CLEAN_DO_CACHE
cls
echo ================================================================
echo          CACHE OTTIMIZZAZIONE RECAPITO
echo ================================================================
echo.
call :CollectCleanupState
echo Cache stimata   : !DO_CACHE_MB! MB
echo Attivita' DO   : !DO_ACTIVE!
echo Riavvio sistema/servicing: !CLEAN_REBOOT_PENDING!
echo.
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCATO] Completa prima il riavvio sistema/servicing pendente.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!DO_CMD_AVAILABLE!"=="YES" (
    echo [INFO] Cmdlet Microsoft Delete-DeliveryOptimizationCache
    echo non disponibile. Usa [9] Archiviazione Windows per la gestione manuale.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!DO_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato Delivery Optimization non sicuro: !DO_ACTIVE!.
    echo La cache non viene cancellata.
    echo.
    pause
    goto :SMART_CLEANUP_MENU
)
choice /C SN /N /M "Cancellare la cache Delivery Optimization? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :SMART_CLEANUP_MENU
call :DoDOCacheClean
echo.
pause
goto :SMART_CLEANUP_MENU


:DoDOCacheClean
set "CLEAN_STATUS=BLOCKED"
call :CollectCleanupState GUARDS
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCATO] Riavvio pendente o stato non determinabile.
    call :Log "[CLEAN DO] Annullata: reboot=!CLEAN_REBOOT_PENDING!."
    exit /b 1
)
if /I not "!PS_CLEAN_OK!"=="YES" (
    echo [BLOCCATO] PowerShell non disponibile.
    call :Log "[CLEAN DO] Annullata: PowerShell non disponibile."
    exit /b 1
)
if /I not "!DO_CMD_AVAILABLE!"=="YES" (
    echo [BLOCCATO] Cmdlet Delete-DeliveryOptimizationCache non disponibile.
    call :Log "[CLEAN DO] Annullata: cmdlet non disponibile."
    exit /b 1
)
if /I not "!DO_ACTIVE!"=="NO" (
    echo [BLOCCATO] Delivery Optimization non e' in stato sicuro: !DO_ACTIVE!.
    call :Log "[CLEAN DO] Annullata: DO_ACTIVE=!DO_ACTIVE!."
    exit /b 1
)
if /I not "!BITS_ACTIVE!"=="NO" (
    echo [BLOCCATO] Stato/job BITS non sicuro: !BITS_ACTIVE!.
    call :Log "[CLEAN DO] Status=BLOCKED BITS=!BITS_ACTIVE!."
    exit /b 1
)
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{Delete-DeliveryOptimizationCache -Force -ErrorAction Stop;exit 0}catch{Write-Host $_.Exception.Message;exit 1}"
set "DO_CLEAN_RC=!ERRORLEVEL!"
if "!DO_CLEAN_RC!"=="0" (
    set "CLEAN_STATUS=SUCCESS"
    echo [OK] Cmdlet di pulizia Delivery Optimization completato.
    echo Quantita rimossa e spazio recuperato: non verificati.
    call :Log "[CLEAN DO] CmdletRC=0; bytes rimossi non verificati."
    exit /b 0
)
set "CLEAN_STATUS=INDETERMINATE"
echo [AVVISO] Pulizia Delivery Optimization non completata; risultato non verificato.
call :Log "[CLEAN DO] Status=INDETERMINATE RC=!DO_CLEAN_RC!."
exit /b 1


:RecommendSingle
set "RS_S=%~2"
if /I "!RS_S!"=="UNKNOWN" exit /b 0
set "RS_I=0"
for /f "tokens=1 delims=." %%A in ("!RS_S!") do set /a RS_I=%%A 2>nul
if !RS_I! GEQ %~3 (echo [VALUTARE] %~1: !RS_S! MB.) else (echo [OK] %~1: !RS_S! MB.)
exit /b 0

:EstimateAgeClean
call :SetAgePolicy %~1
if errorlevel 1 exit /b 1
set "WURA_AGE_RAW=%WURA_WORKDIR%\AgeEstimate.tmp"
set "WURA_AGE_VALID=%WURA_WORKDIR%\AgeEstimate.valid"
del /q "!WURA_AGE_RAW!" "!WURA_AGE_VALID!" >nul 2>&1
cscript //nologo "%CLEAN_HELPER%" estimateage "!WURA_CLEAN_PATH!" "!WURA_CLEAN_HOURS!" "!WURA_CLEAN_EXT!" >"!WURA_AGE_RAW!" 2>>"%LOG%"
if not errorlevel 1 call :ParseAgeEstimate
if not errorlevel 1 if exist "!WURA_AGE_VALID!" for /f "usebackq tokens=1,2 delims==" %%A in ("!WURA_AGE_VALID!") do set "%~2_%%A=%%B"
del /q "!WURA_AGE_RAW!" "!WURA_AGE_VALID!" >nul 2>&1
exit /b 0

:ParseAgeEstimate
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$lines=[IO.File]::ReadAllLines($env:WURA_AGE_RAW);if($lines.Count -ne 4){throw 'count'};$keys=@('TOTAL_BYTES','CANDIDATE_BYTES','EXCLUDED_BYTES','REPARSE_SKIPPED');$v=@{};foreach($line in $lines){if($line -cnotmatch '^([A-Z_]+)=([0-9]{1,16})$' -or $Matches[1] -cnotin $keys -or $v.ContainsKey($Matches[1])){throw 'format'};$v[$Matches[1]]=[decimal]$Matches[2]};if($v.TOTAL_BYTES -ne ($v.CANDIDATE_BYTES+$v.EXCLUDED_BYTES)){throw 'sum'};$c=[Globalization.CultureInfo]::InvariantCulture;$o=@('MB='+($v.TOTAL_BYTES/1MB).ToString('0.000',$c);'CANDIDATE_MB='+($v.CANDIDATE_BYTES/1MB).ToString('0.000',$c);'EXCLUDED_MB='+($v.EXCLUDED_BYTES/1MB).ToString('0.000',$c);'CANDIDATE_BYTES='+$v.CANDIDATE_BYTES.ToString($c);'REPARSE_SKIPPED='+$v.REPARSE_SKIPPED.ToString($c));[IO.File]::WriteAllLines($env:WURA_AGE_VALID,$o,[Text.Encoding]::ASCII);exit 0}catch{exit 1}" >nul 2>&1
exit /b !ERRORLEVEL!

:ShowAgeEstimate
for %%V in (%~2) do (
    if "!%%V_CANDIDATE_BYTES!"=="UNKNOWN" (
        echo %~1: stima non determinabile.
    ) else (
        echo %~1: totale !%%V_MB! MB, candidati !%%V_CANDIDATE_MB! MB, esclusi !%%V_EXCLUDED_MB! MB.
        if not "!%%V_REPARSE_SKIPPED!"=="0" echo     Reparse point saltati: !%%V_REPARSE_SKIPPED!; spazio non misurato.
    )
)
exit /b 0

:SetAgePolicy
set "WURA_CLEAN_TAG=%~1"
set "WURA_CLEAN_PATH="
set "WURA_CLEAN_HOURS="
set "WURA_CLEAN_EXT="
if /I "%~1"=="TEMP_USER" (set "WURA_CLEAN_PATH=!TEMP!"& set "WURA_CLEAN_HOURS=72")
if /I "%~1"=="TEMP_WIN" (set "WURA_CLEAN_PATH=!SystemRoot!\Temp"& set "WURA_CLEAN_HOURS=72")
if /I "%~1"=="DIRECTX" (set "WURA_CLEAN_PATH=!LOCALAPPDATA!\D3DSCache"& set "WURA_CLEAN_HOURS=168")
if /I "%~1"=="WER_ARCHIVE" (set "WURA_CLEAN_PATH=!ProgramData!\Microsoft\Windows\WER\ReportArchive"& set "WURA_CLEAN_HOURS=336")
if /I "%~1"=="WER_QUEUE" (set "WURA_CLEAN_PATH=!ProgramData!\Microsoft\Windows\WER\ReportQueue"& set "WURA_CLEAN_HOURS=336")
if /I "%~1"=="WU_DOWNLOAD" (set "WURA_CLEAN_PATH=!SystemRoot!\SoftwareDistribution\Download"& set "WURA_CLEAN_HOURS=0")
for %%T in (TEMP_USER TEMP_WIN) do if /I "%~1"=="%%T" set "WURA_CLEAN_EXT=exe,dll,sys,com,scr,cpl,ocx,drv,msi,msp,msix,appx,appxbundle,cab,bat,cmd,ps1,vbs,js,wsf"
if not defined WURA_CLEAN_PATH exit /b 1
call :ValidateCleanupTarget
exit /b !ERRORLEVEL!

:ValidateCleanupTarget
if not exist "%PS%" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$t=$env:WURA_CLEAN_TAG;$p=[IO.Path]::GetFullPath($env:WURA_CLEAN_PATH).TrimEnd([char]92);$m=@{TEMP_USER=($env:LOCALAPPDATA+'\Temp');TEMP_WIN=($env:SystemRoot+'\Temp');WU_DOWNLOAD=($env:SystemRoot+'\SoftwareDistribution\Download');DIRECTX=($env:LOCALAPPDATA+'\D3DSCache');WER_ARCHIVE=($env:ProgramData+'\Microsoft\Windows\WER\ReportArchive');WER_QUEUE=($env:ProgramData+'\Microsoft\Windows\WER\ReportQueue')};if(-not $m.ContainsKey($t)){exit 3};$expected=[IO.Path]::GetFullPath($m[$t]).TrimEnd([char]92);if(-not [string]::Equals($p,$expected,[StringComparison]::OrdinalIgnoreCase)){exit 4};if([IO.Path]::GetPathRoot($p).TrimEnd([char]92) -eq $p){exit 5};if($t -eq 'TEMP_USER' -and -not $env:LOCALAPPDATA.EndsWith('\AppData\Local',[StringComparison]::OrdinalIgnoreCase)){exit 6};$current=$p;while($current){try{$attr=[IO.File]::GetAttributes($current);if(($attr -band [IO.FileAttributes]::ReparsePoint) -or -not ($attr -band [IO.FileAttributes]::Directory)){exit 7}}catch [IO.FileNotFoundException]{}catch [IO.DirectoryNotFoundException]{};$parent=[IO.Directory]::GetParent($current);if($null -eq $parent){break};$current=$parent.FullName};exit 0}catch{exit 8}" >nul 2>&1
exit /b !ERRORLEVEL!
:RunAgeClean
set "CLEAN_STATUS=BLOCKED"
call :SetAgePolicy %~1
if errorlevel 1 (
    echo [BLOCCATO] [%~1] Target di pulizia non autorizzato/non sicuro.
    call :Log "[CLEAN %~1] Status=BLOCKED Target rifiutato."
    exit /b 1
)
set "CLEAN_STATUS=FAILED"
call :VerifyCleanupHelperHash
if errorlevel 1 exit /b 1
set "RAC_RESULT=%WURA_WORKDIR%\WURA_clean_%RANDOM%_%RANDOM%.tmp"
del /q "%RAC_RESULT%" >nul 2>&1
cscript //nologo "%CLEAN_HELPER%" cleanage "!WURA_CLEAN_PATH!" "!WURA_CLEAN_HOURS!" "!WURA_CLEAN_EXT!" >"%RAC_RESULT%" 2>>"%LOG%"
set "RAC_RC=!ERRORLEVEL!"
call :ValidateCleanResult "!RAC_RESULT!"
set "RAC_PARSE_RC=!ERRORLEVEL!"
del /q "%RAC_RESULT%" >nul 2>&1
if not "!RAC_PARSE_RC!"=="0" (
    set "CLEAN_STATUS=INDETERMINATE"
    set "WURA_RECOVERY_REQUIRED=YES"
    echo [ERRORE] [%~1] Risultato non valido; modifiche possibili, non ripetere automaticamente.
    call :Log "[CLEAN %~1] Status=INDETERMINATE HelperRC=!RAC_RC! ParseRC=!RAC_PARSE_RC!."
    exit /b 1
)
call :ClassifyCleanResult "!RAC_RC!"
echo [%~1] Stato=!CLEAN_STATUS! Esaminati=!CL_SCANNED! Candidati=!CL_ELIGIBLE! Eliminati=!CL_DELETED! Falliti=!CL_FAILED! DimLogicaRimossa=!CL_FREED_MB! MB
call :Log "[CLEAN %~1] Status=!CLEAN_STATUS! Freed=!CL_FREED_MB!MB Deleted=!CL_DELETED! Failed=!CL_FAILED! HelperRC=!RAC_RC!."
if /I "!CLEAN_STATUS!"=="SKIPPED" exit /b 0
if /I not "!CLEAN_STATUS!"=="SUCCESS" exit /b 1
exit /b 0

:ValidateCleanResult
for %%K in (SCANNED ELIGIBLE DELETED FAILED SKIPPED FREED_MB) do set "CL_%%K=UNKNOWN"
set "CLEAN_RAW=%~1"
set "CLEAN_VALID=%WURA_WORKDIR%\WURA_Validated_%RANDOM%_%RANDOM%.tmp"
del /q "!CLEAN_VALID!" >nul 2>&1
if not exist "%PS%" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$keys=@('SCANNED','ELIGIBLE','DELETED','FAILED','SKIPPED','FREED_MB');$r=@{};$f=Get-Item -LiteralPath $env:CLEAN_RAW -ErrorAction Stop;if($f.Length -gt 2048 -or $f.Length -eq 0){throw 'size'};foreach($line in [IO.File]::ReadAllLines($env:CLEAN_RAW)){if(-not ($line -cmatch '^([A-Z_]+)=([0-9]+(?:\.[0-9]+)?)$')){throw 'syntax'};$k=$Matches[1];$v=$Matches[2];if($k -cnotin $keys -or $r.ContainsKey($k)){throw 'key'};if($k -eq 'FREED_MB'){if($v -notmatch '^[0-9]{1,15}(?:\.[0-9]{1,3})?$'){throw 'decimal'};$r[$k]=[decimal]::Parse($v,[Globalization.CultureInfo]::InvariantCulture)}else{if($v -notmatch '^[0-9]{1,10}$'){throw 'integer'};$r[$k]=[long]$v;if($r[$k] -gt 2147483647){throw 'range'}}};if($r.Count -ne $keys.Count){throw 'missing'};if($r.DELETED -gt $r.ELIGIBLE -or $r.ELIGIBLE -gt $r.SCANNED -or ($r.SKIPPED+$r.ELIGIBLE) -gt $r.SCANNED -or ($r.DELETED -eq 0 -and $r.FREED_MB -ne 0) -or ($r.ELIGIBLE-$r.DELETED) -gt $r.FAILED){throw 'relation'};$lines=@(foreach($k in $keys){$k+'='+$r[$k].ToString([Globalization.CultureInfo]::InvariantCulture)});[IO.File]::WriteAllLines($env:CLEAN_VALID,$lines,[Text.Encoding]::ASCII);exit 0}catch{exit 1}" >nul 2>&1
set "CLEAN_PARSE_RC=!ERRORLEVEL!"
if not "!CLEAN_PARSE_RC!"=="0" (
    del /q "!CLEAN_VALID!" >nul 2>&1
    exit /b 1
)
if not exist "!CLEAN_VALID!" exit /b 1
for /f "usebackq tokens=1,* delims==" %%A in ("!CLEAN_VALID!") do set "CL_%%A=%%B"
del /q "!CLEAN_VALID!" >nul 2>&1
for %%K in (SCANNED ELIGIBLE DELETED FAILED SKIPPED FREED_MB) do if "!CL_%%K!"=="UNKNOWN" exit /b 1
exit /b 0

:ClassifyCleanResult
set "CLEAN_STATUS=FAILED"
if "%~1"=="0" if "!CL_FAILED!"=="0" set "CLEAN_STATUS=SUCCESS"
if /I not "!CLEAN_STATUS!"=="SUCCESS" if not "!CL_DELETED!"=="0" set "CLEAN_STATUS=PARTIAL"
if /I "!CLEAN_STATUS!"=="SUCCESS" if "!CL_DELETED!"=="0" set "CLEAN_STATUS=SKIPPED"
exit /b 0

:SmartDXAuto
set "CLEAN_STATUS=INDETERMINATE"
if "!DX_CACHE_CANDIDATE_BYTES!"=="UNKNOWN" exit /b 0
"%PS%" -NoProfile -NonInteractive -Command "if([decimal]$env:DX_CACHE_CANDIDATE_BYTES -ge 100MB){exit 10};exit 11" >nul 2>&1
if "!ERRORLEVEL!"=="11" (set "CLEAN_STATUS=SKIPPED"& exit /b 0)
if not "!ERRORLEVEL!"=="10" exit /b 1
call :DoDXCacheClean
exit /b !ERRORLEVEL!

:CLEAN_DX_CACHE
cls
echo ================================================================
echo                  CACHE GRAFICA DIRECTX
echo ================================================================
echo.
call :CollectCleanupState
call :ShowAgeEstimate "Cache D3DSCache" DX_CACHE
echo Verranno rimossi solo file oltre 7 giorni; saranno ricreati.
echo.
choice /C SN /N /M "Pulire la cache DirectX? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :SMART_CLEANUP_MENU
call :DoDXCacheClean
pause
goto :SMART_CLEANUP_MENU

:DoDXCacheClean
set "CLEAN_STATUS=FAILED"
call :EnsureCleanupHelper
if errorlevel 1 (
    echo [ERRORE] Helper non disponibile.
    exit /b 1
)
call :RunAgeClean DIRECTX
exit /b !ERRORLEVEL!

:CLEAN_ERROR_REPORTS
cls
echo ================================================================
echo               RAPPORTI ERRORI E DUMP WINDOWS
echo ================================================================
echo.
call :CollectCleanupState
call :ShowAgeEstimate "WER archivio" WER_ARCHIVE
call :ShowAgeEstimate "WER coda" WER_QUEUE
echo Minidump     : !MINIDUMP_MB! MB
echo MEMORY.DMP   : !MEMORY_DMP_MB! MB
echo.
echo [1] Pulisci rapporti WER piu' vecchi di 14 giorni
echo [2] Apri Archiviazione Windows per dump/minidump
echo [3] Torna
echo.
echo MEMORY.DMP e Minidump NON vengono cancellati dal BAT.
choice /C 123 /N /M "Seleziona [1-3]: "
if !ERRORLEVEL! LSS 1 goto :CLEAN_ERROR_REPORTS
if !ERRORLEVEL! GTR 3 goto :CLEAN_ERROR_REPORTS
if errorlevel 3 goto :SMART_CLEANUP_MENU
if errorlevel 2 goto :OPEN_STORAGE_WER
if errorlevel 1 goto :DO_CLEAN_WER

:DO_CLEAN_WER
choice /C SN /N /M "Eliminare WER oltre 14 giorni? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :CLEAN_ERROR_REPORTS
call :EnsureCleanupHelper
if errorlevel 1 (echo [ERRORE] Helper non disponibile.& pause& goto :CLEAN_ERROR_REPORTS)
set "WER_CLEAN_ERRORS=0"
call :RunAgeClean WER_ARCHIVE
if errorlevel 1 (
    echo [AVVISO] Archivio WER non completato; coda non toccata.
    pause
    goto :SMART_CLEANUP_MENU
)
call :RunAgeClean WER_QUEUE
if errorlevel 1 set /a WER_CLEAN_ERRORS+=1
if !WER_CLEAN_ERRORS! GTR 0 echo [AVVISO] Pulizia WER completata con errori helper.
pause
goto :SMART_CLEANUP_MENU

:EnsureCleanupHelper
set "CLEAN_HELPER_DIR=%WURA_WORKDIR%"
set "CLEAN_HELPER=%CLEAN_HELPER_DIR%\WURA_CleanupHelper_RC14.vbs"
set "CLEAN_HELPER_B64=%WURA_WORKDIR%\WURA_CleanupHelper_RC14_%RANDOM%_%RANDOM%.b64"
if /I "!CLEAN_HELPER_READY!"=="YES" if exist "%CLEAN_HELPER%" (
    call :VerifyCleanupHelperHash
    if not errorlevel 1 exit /b 0
    call :Log "[HELPER] Hash non valido: helper rigenerato prima dell'esecuzione."
)
set "CLEAN_HELPER_READY=NO"
if not exist "%CLEAN_HELPER_DIR%\" md "%CLEAN_HELPER_DIR%" >nul 2>&1
if not exist "%CLEAN_HELPER_DIR%\" (
    call :Log "[HELPER] Impossibile creare directory helper."
    exit /b 1
)
del /q "%CLEAN_HELPER%" "%CLEAN_HELPER_B64%" >nul 2>&1
> "%CLEAN_HELPER_B64%" (
    echo T3B0aW9uIEV4cGxpY2l0DQpPbiBFcnJvciBSZXN1bWUgTmV4dA0KJ1dVUkFfQ0xFQU5VUF9IRUxQ
    echo RVJfUkMxNA0KQ29uc3QgQVRUUl9SRUFET05MWT0xDQpDb25zdCBBVFRSX1JFUEFSU0UgPSAxMDI0
    echo DQpEaW0gZnNvLCBtb2RlDQpTZXQgZnNvID0gQ3JlYXRlT2JqZWN0KCJTY3JpcHRpbmcuRmlsZVN5
    echo c3RlbU9iamVjdCIpDQpJZiBFcnIuTnVtYmVyPD4wIFRoZW4gV1NjcmlwdC5RdWl0IDINCklmIFdT
    echo Y3JpcHQuQXJndW1lbnRzLkNvdW50IDwgMSBUaGVuIFdTY3JpcHQuUXVpdCAyDQptb2RlPUxDYXNl
    echo KFdTY3JpcHQuQXJndW1lbnRzKDApKQ0KRnVuY3Rpb24gRG90TnVtKHYsZCkNCiBEaW0geA0KIHg9
    echo Q1N0cihSb3VuZCh2LGQpKQ0KIERvdE51bT1SZXBsYWNlKHgsIiwiLCIuIikNCkVuZCBGdW5jdGlv
    echo bg0KRnVuY3Rpb24gRm9sZGVyQnl0ZXMocCkNCiBPbiBFcnJvciBSZXN1bWUgTmV4dA0KIERpbSBm
    echo ZCxmaSxzZix0LHosYSxuLGZjLGRjDQogRm9sZGVyQnl0ZXM9LTE6dD0wDQogRXJyLkNsZWFyOlNl
    echo dCBmZD1mc28uR2V0Rm9sZGVyKHApDQogSWYgRXJyLk51bWJlcjw+MCBUaGVuDQogIG49RXJyLk51
    echo bWJlcjpFcnIuQ2xlYXINCiAgSWYgbj03NiBPciBuPTUzIFRoZW4gRm9sZGVyQnl0ZXM9MA0KICBF
    echo eGl0IEZ1bmN0aW9uDQogRW5kIElmDQogRXJyLkNsZWFyOmE9ZmQuQXR0cmlidXRlcw0KIElmIEVy
    echo ci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xlYXI6RXhpdCBGdW5jdGlvbg0KIElmIChhIEFuZCBBVFRS
    echo X1JFUEFSU0UpPD4wIFRoZW4gRXhpdCBGdW5jdGlvbg0KIEVyci5DbGVhcjpTZXQgZmM9ZmQuRmls
    echo ZXMNCiBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiBGb3Ig
    echo RWFjaCBmaSBJbiBmYw0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVu
    echo Y3Rpb24NCiAgYT1maS5BdHRyaWJ1dGVzDQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xl
    echo YXI6RXhpdCBGdW5jdGlvbg0KICBJZiAoYSBBbmQgQVRUUl9SRVBBUlNFKT0wIFRoZW4NCiAgIHo9
    echo Q0RibChmaS5TaXplKQ0KICAgSWYgRXJyLk51bWJlcjw+MCBUaGVuIEVyci5DbGVhcjpFeGl0IEZ1
    echo bmN0aW9uDQogICB0PXQreg0KICBFbmQgSWYNCiBOZXh0DQogSWYgRXJyLk51bWJlcjw+MCBUaGVu
    echo IEVyci5DbGVhcjpFeGl0IEZ1bmN0aW9uDQogU2V0IGRjPWZkLlN1YkZvbGRlcnMNCiBJZiBFcnIu
    echo TnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiBGb3IgRWFjaCBzZiBJbiBk
    echo Yw0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiAgYT1z
    echo Zi5BdHRyaWJ1dGVzDQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xlYXI6RXhpdCBGdW5j
    echo dGlvbg0KICBJZiAoYSBBbmQgQVRUUl9SRVBBUlNFKT0wIFRoZW4NCiAgIHo9Rm9sZGVyQnl0ZXMo
    echo c2YuUGF0aCkNCiAgIElmIEVyci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xlYXI6RXhpdCBGdW5jdGlv
    echo bg0KICAgSWYgejwwIFRoZW4gRXhpdCBGdW5jdGlvbg0KICAgdD10K3oNCiAgRW5kIElmDQogTmV4
    echo dA0KIElmIEVyci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xlYXI6RXhpdCBGdW5jdGlvbg0KIEZvbGRl
    echo ckJ5dGVzPXQNCkVuZCBGdW5jdGlvbg0KRnVuY3Rpb24gRXh0Qnl0ZXMocCxlKQ0KIE9uIEVycm9y
    echo IFJlc3VtZSBOZXh0DQogRGltIGZkLGZpLHQseixuLGZjLGENCiBFeHRCeXRlcz0tMTp0PTANCiBF
    echo cnIuQ2xlYXI6U2V0IGZkPWZzby5HZXRGb2xkZXIocCkNCiBJZiBFcnIuTnVtYmVyPD4wIFRoZW4N
    echo CiAgbj1FcnIuTnVtYmVyOkVyci5DbGVhcg0KICBJZiBuPTc2IE9yIG49NTMgVGhlbiBFeHRCeXRl
    echo cz0wDQogIEV4aXQgRnVuY3Rpb24NCiBFbmQgSWYNCiBhPWZkLkF0dHJpYnV0ZXMNCiBJZiBFcnIu
    echo TnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiBJZiAoYSBBbmQgQVRUUl9S
    echo RVBBUlNFKTw+MCBUaGVuIEV4aXQgRnVuY3Rpb24NCiBTZXQgZmM9ZmQuRmlsZXMNCiBJZiBFcnIu
    echo TnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiBGb3IgRWFjaCBmaSBJbiBm
    echo Yw0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOkV4aXQgRnVuY3Rpb24NCiAgYT1m
    echo aS5BdHRyaWJ1dGVzDQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBFcnIuQ2xlYXI6RXhpdCBGdW5j
    echo dGlvbg0KICBJZiAoYSBBbmQgQVRUUl9SRVBBUlNFKT0wIFRoZW4NCiAgIElmIExDYXNlKGZzby5H
    echo ZXRFeHRlbnNpb25OYW1lKGZpLk5hbWUpKT1MQ2FzZShlKSBUaGVuDQogICAgej1DRGJsKGZpLlNp
    echo emUpDQogICAgSWYgRXJyLk51bWJlcjw+MCBUaGVuIEVyci5DbGVhcjpFeGl0IEZ1bmN0aW9uDQog
    echo ICAgdD10K3oNCiAgIEVuZCBJZg0KICAgSWYgRXJyLk51bWJlcjw+MCBUaGVuIEVyci5DbGVhcjpF
    echo eGl0IEZ1bmN0aW9uDQogIEVuZCBJZg0KIE5leHQNCiBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gRXJy
    echo LkNsZWFyOkV4aXQgRnVuY3Rpb24NCiBFeHRCeXRlcz10DQpFbmQgRnVuY3Rpb24NCkZ1bmN0aW9u
    echo IFByb3RlY3RlZChmbixjc3YpDQogRGltIGV4LGEsaQ0KIFByb3RlY3RlZD1GYWxzZQ0KIElmIExl
    echo bihjc3YpPTAgVGhlbiBFeGl0IEZ1bmN0aW9uDQogZXg9TENhc2UoZnNvLkdldEV4dGVuc2lvbk5h
    echo bWUoZm4pKQ0KIGE9U3BsaXQoTENhc2UoY3N2KSwiLCIpDQogRm9yIGk9MCBUbyBVQm91bmQoYSkN
    echo CiAgSWYgZXg9VHJpbShhKGkpKSBUaGVuIFByb3RlY3RlZD1UcnVlOiBFeGl0IEZ1bmN0aW9uDQog
    echo TmV4dA0KRW5kIEZ1bmN0aW9uDQpEaW0gc2Nhbm5lZCxlbGlnaWJsZSxkZWxldGVkLGZhaWxlZCxz
    echo a2lwcGVkLGZyZWVkLHRvdGFsQnl0ZXMsY2FuZGlkYXRlQnl0ZXMsZXhjbHVkZWRCeXRlcyxsaW5r
    echo Q291bnQNCnNjYW5uZWQ9MDplbGlnaWJsZT0wOmRlbGV0ZWQ9MDpmYWlsZWQ9MDpza2lwcGVkPTA6
    echo ZnJlZWQ9MA0KU3ViIENsZWFuQWdlKHAsY3V0LGNzdixwcmV2aWV3KQ0KIE9uIEVycm9yIFJlc3Vt
    echo ZSBOZXh0DQogRGltIGZkLGZpLHNmLHosbG0sYSxmaWxlcyxrZXksZmlsZVBhdGgsZmMsZGMsZGly
    echo cyxhdHRyLG4NCiBFcnIuQ2xlYXINCiBTZXQgZmQ9ZnNvLkdldEZvbGRlcihwKQ0KIElmIEVyci5O
    echo dW1iZXI8PjAgVGhlbg0KICBuPUVyci5OdW1iZXI6RXJyLkNsZWFyDQogICcgT25seSBleHBsaWNp
    echo dCBwYXRoL2ZpbGUgbm90IGZvdW5kIGlzIGEgbm8tb3A7IGFjY2VzcyBkZW5pZWQgaXMgZmFpbHVy
    echo ZS4NCiAgSWYgbjw+NzYgQW5kIG48PjUzIFRoZW4gZmFpbGVkPWZhaWxlZCsxDQogIEV4aXQgU3Vi
    echo DQogRW5kIElmDQogRXJyLkNsZWFyOmE9ZmQuQXR0cmlidXRlcw0KIElmIEVyci5OdW1iZXI8PjAg
    echo VGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogSWYgKGEgQW5kIEFUVFJf
    echo UkVQQVJTRSk8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXhpdCBTdWINCiBFcnIuQ2xlYXI6U2V0
    echo IGZpbGVzPUNyZWF0ZU9iamVjdCgiU2NyaXB0aW5nLkRpY3Rpb25hcnkiKQ0KIElmIEVyci5OdW1i
    echo ZXI8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogRXJyLkNsZWFy
    echo OlNldCBkaXJzPUNyZWF0ZU9iamVjdCgiU2NyaXB0aW5nLkRpY3Rpb25hcnkiKQ0KIElmIEVyci5O
    echo dW1iZXI8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogRXJyLkNs
    echo ZWFyOlNldCBmYz1mZC5GaWxlcw0KIElmIEVyci5OdW1iZXI8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVk
    echo KzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogRXJyLkNsZWFyOlNldCBkYz1mZC5TdWJGb2xkZXJzDQog
    echo SWYgRXJyLk51bWJlcjw+MCBUaGVuIGZhaWxlZD1mYWlsZWQrMTpFcnIuQ2xlYXI6RXhpdCBTdWIN
    echo CiAnIFNuYXBzaG90IG5hbWVzIGJlZm9yZSBkZWxldGluZzsgYW55IGVudW1lcmF0aW9uIGVycm9y
    echo IGFib3J0cyB0aGlzIGRpcmVjdG9yeS4NCiBFcnIuQ2xlYXINCiBGb3IgRWFjaCBmaSBJbiBmYw0K
    echo ICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gZmFpbGVkPWZhaWxlZCsxOkVyci5DbGVhcjpFeGl0IFN1
    echo Yg0KICBmaWxlUGF0aD1maS5QYXRoDQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBmYWlsZWQ9ZmFp
    echo bGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogIGZpbGVzLkFkZCBDU3RyKGZpbGVzLkNvdW50KSxm
    echo aWxlUGF0aA0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gZmFpbGVkPWZhaWxlZCsxOkVyci5DbGVh
    echo cjpFeGl0IFN1Yg0KIE5leHQNCiBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gZmFpbGVkPWZhaWxlZCsx
    echo OkVyci5DbGVhcjpFeGl0IFN1Yg0KIEZvciBFYWNoIHNmIEluIGRjDQogIElmIEVyci5OdW1iZXI8
    echo PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogIGE9c2YuQXR0cmli
    echo dXRlcw0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4gZmFpbGVkPWZhaWxlZCsxOkVyci5DbGVhcjpF
    echo eGl0IFN1Yg0KICBJZiAoYSBBbmQgQVRUUl9SRVBBUlNFKT0wIFRoZW4NCiAgIGZpbGVQYXRoPXNm
    echo LlBhdGgNCiAgIElmIEVyci5OdW1iZXI8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFy
    echo OkV4aXQgU3ViDQogICBkaXJzLkFkZCBDU3RyKGRpcnMuQ291bnQpLGZpbGVQYXRoDQogICBJZiBF
    echo cnIuTnVtYmVyPD4wIFRoZW4gZmFpbGVkPWZhaWxlZCsxOkVyci5DbGVhcjpFeGl0IFN1Yg0KICBF
    echo bHNlDQogICBsaW5rQ291bnQ9bGlua0NvdW50KzENCiAgRW5kIElmDQogTmV4dA0KIElmIEVyci5O
    echo dW1iZXI8PjAgVGhlbiBmYWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyOkV4aXQgU3ViDQogRm9yIEVh
    echo Y2gga2V5IEluIGZpbGVzLktleXMNCiAgRXJyLkNsZWFyOlNldCBmaT1mc28uR2V0RmlsZShmaWxl
    echo cyhrZXkpKQ0KICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4NCiAgIGZhaWxlZD1mYWlsZWQrMTpFcnIu
    echo Q2xlYXINCiAgRWxzZQ0KICAgc2Nhbm5lZD1zY2FubmVkKzENCiAgIEVyci5DbGVhcjphPWZpLkF0
    echo dHJpYnV0ZXMNCiAgIElmIEVyci5OdW1iZXI8PjAgVGhlbg0KICAgIGZhaWxlZD1mYWlsZWQrMTpF
    echo cnIuQ2xlYXINCiAgIEVsc2VJZiAoYSBBbmQgQVRUUl9SRVBBUlNFKTw+MCBUaGVuDQogICAgc2tp
    echo cHBlZD1za2lwcGVkKzE6bGlua0NvdW50PWxpbmtDb3VudCsxDQogICBFbHNlDQogICAgRXJyLkNs
    echo ZWFyDQogICAgbG09ZmkuRGF0ZUxhc3RNb2RpZmllZA0KICAgIGZpbGVQYXRoPWZpLk5hbWUNCiAg
    echo ICBJZiBFcnIuTnVtYmVyPD4wIFRoZW4NCiAgICAgZmFpbGVkPWZhaWxlZCsxOkVyci5DbGVhcg0K
    echo ICAgIEVsc2UNCiAgICAgRXJyLkNsZWFyDQogICAgIElmIHByZXZpZXcgVGhlbg0KICAgICAgej1D
    echo RGJsKGZpLlNpemUpDQogICAgICBJZiBFcnIuTnVtYmVyPTAgVGhlbiB0b3RhbEJ5dGVzPXRvdGFs
    echo Qnl0ZXMreg0KICAgICBFbmQgSWYNCiAgICAgSWYgRXJyLk51bWJlcjw+MCBUaGVuDQogICAgICBm
    echo YWlsZWQ9ZmFpbGVkKzE6RXJyLkNsZWFyDQogICAgIEVsc2VJZiBsbT49Y3V0IE9yIChhIEFuZCBB
    echo VFRSX1JFQURPTkxZKTw+MCBPciBQcm90ZWN0ZWQoZmlsZVBhdGgsY3N2KSBUaGVuDQogICAgICBz
    echo a2lwcGVkPXNraXBwZWQrMQ0KICAgICAgSWYgcHJldmlldyBUaGVuIGV4Y2x1ZGVkQnl0ZXM9ZXhj
    echo bHVkZWRCeXRlcyt6DQogICAgIEVsc2UNCiAgICAgIGVsaWdpYmxlPWVsaWdpYmxlKzENCiAgICAg
    echo IElmIHByZXZpZXcgVGhlbg0KICAgICAgIGNhbmRpZGF0ZUJ5dGVzPWNhbmRpZGF0ZUJ5dGVzK3oN
    echo CiAgICAgIEVsc2UNCiAgICAgICBFcnIuQ2xlYXI6ej1DRGJsKGZpLlNpemUpDQogICAgICAgSWYg
    echo RXJyLk51bWJlcjw+MCBUaGVuDQogICAgICAgIGZhaWxlZD1mYWlsZWQrMTpFcnIuQ2xlYXINCiAg
    echo ICAgICBFbHNlDQogICAgICAgIEVyci5DbGVhcg0KICAgICAgICBmaS5EZWxldGUgRmFsc2UNCiAg
    echo ICAgICAgSWYgRXJyLk51bWJlcj0wIFRoZW4gZGVsZXRlZD1kZWxldGVkKzE6ZnJlZWQ9ZnJlZWQr
    echo eiBFbHNlIGZhaWxlZD1mYWlsZWQrMTpFcnIuQ2xlYXINCiAgICAgICBFbmQgSWYNCiAgICAgIEVu
    echo ZCBJZg0KICAgICBFbmQgSWYNCiAgICBFbmQgSWYNCiAgIEVuZCBJZg0KICBFbmQgSWYNCiBOZXh0
    echo DQogSWYgRXJyLk51bWJlcjw+MCBUaGVuIGZhaWxlZD1mYWlsZWQrMTpFcnIuQ2xlYXI6RXhpdCBT
    echo dWINCiBGb3IgRWFjaCBrZXkgSW4gZGlycy5LZXlzDQogIEVyci5DbGVhcg0KICBDbGVhbkFnZSBk
    echo aXJzKGtleSksY3V0LGNzdixwcmV2aWV3DQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBmYWlsZWQ9
    echo ZmFpbGVkKzE6RXJyLkNsZWFyDQogTmV4dA0KRW5kIFN1Yg0KU2VsZWN0IENhc2UgbW9kZQ0KIENh
    echo c2UgInNpemVtYjEiDQogIElmIFdTY3JpcHQuQXJndW1lbnRzLkNvdW50PDIgVGhlbiBXU2NyaXB0
    echo LlF1aXQgMg0KICBEaW0gc2l6ZVJlc3VsdA0KICBzaXplUmVzdWx0PUZvbGRlckJ5dGVzKFdTY3Jp
    echo cHQuQXJndW1lbnRzKDEpKQ0KICBJZiBzaXplUmVzdWx0PDAgVGhlbiBXU2NyaXB0LkVjaG8gIlVO
    echo S05PV04iOldTY3JpcHQuUXVpdCAxDQogIFdTY3JpcHQuRWNobyBEb3ROdW0oc2l6ZVJlc3VsdC8x
    echo MDQ4NTc2LDEpDQogQ2FzZSAiZmlsZW1iMSINCiAgSWYgV1NjcmlwdC5Bcmd1bWVudHMuQ291bnQ8
    echo MiBUaGVuIFdTY3JpcHQuUXVpdCAyDQogIElmIGZzby5GaWxlRXhpc3RzKFdTY3JpcHQuQXJndW1l
    echo bnRzKDEpKSBUaGVuIFdTY3JpcHQuRWNobyBEb3ROdW0oQ0RibChmc28uR2V0RmlsZShXU2NyaXB0
    echo LkFyZ3VtZW50cygxKSkuU2l6ZSkvMTA0ODU3NiwxKSBFbHNlIFdTY3JpcHQuRWNobyAiMCINCiBD
    echo YXNlICJleHRtYjEiDQogIElmIFdTY3JpcHQuQXJndW1lbnRzLkNvdW50PDMgVGhlbiBXU2NyaXB0
    echo LlF1aXQgMg0KICBzaXplUmVzdWx0PUV4dEJ5dGVzKFdTY3JpcHQuQXJndW1lbnRzKDEpLFdTY3Jp
    echo cHQuQXJndW1lbnRzKDIpKQ0KICBJZiBzaXplUmVzdWx0PDAgVGhlbiBXU2NyaXB0LkVjaG8gIlVO
    echo S05PV04iOldTY3JpcHQuUXVpdCAxDQogIFdTY3JpcHQuRWNobyBEb3ROdW0oc2l6ZVJlc3VsdC8x
    echo MDQ4NTc2LDEpDQogQ2FzZSAiZGlza2ZyZWVnYjEiDQogIElmIFdTY3JpcHQuQXJndW1lbnRzLkNv
    echo dW50PDIgVGhlbiBXU2NyaXB0LlF1aXQgMg0KICBEaW0gZA0KICBFcnIuQ2xlYXI6U2V0IGQ9ZnNv
    echo LkdldERyaXZlKGZzby5HZXREcml2ZU5hbWUoV1NjcmlwdC5Bcmd1bWVudHMoMSkpKQ0KICBJZiBF
    echo cnIuTnVtYmVyPD4wIFRoZW4gRXJyLkNsZWFyOldTY3JpcHQuRWNobyAiVU5LTk9XTiIgRWxzZSBX
    echo U2NyaXB0LkVjaG8gRG90TnVtKENEYmwoZC5GcmVlU3BhY2UpLzEwNzM3NDE4MjQsMSkNCiBDYXNl
    echo ICJjbGVhbmFnZSIsICJlc3RpbWF0ZWFnZSINCiAgSWYgV1NjcmlwdC5Bcmd1bWVudHMuQ291bnQ8
    echo NCBUaGVuIFdTY3JpcHQuUXVpdCAyDQogIERpbSBwLGgsYyxjdXQNCiAgcD1XU2NyaXB0LkFyZ3Vt
    echo ZW50cygxKTpoPUNEYmwoV1NjcmlwdC5Bcmd1bWVudHMoMikpOmM9V1NjcmlwdC5Bcmd1bWVudHMo
    echo MykNCiAgSWYgRXJyLk51bWJlcjw+MCBUaGVuIFdTY3JpcHQuUXVpdCAyDQogIGN1dD1EYXRlQWRk
    echo KCJoIiwtaCxOb3cpDQogIElmIEVyci5OdW1iZXI8PjAgVGhlbiBXU2NyaXB0LlF1aXQgMg0KIHRv
    echo dGFsQnl0ZXM9MDpjYW5kaWRhdGVCeXRlcz0wOmV4Y2x1ZGVkQnl0ZXM9MDpsaW5rQ291bnQ9MA0K
    echo IENsZWFuQWdlIHAsY3V0LGMsKG1vZGU9ImVzdGltYXRlYWdlIikNCiBJZiBtb2RlPSJlc3RpbWF0
    echo ZWFnZSIgVGhlbg0KICBJZiBmYWlsZWQ+MCBUaGVuIFdTY3JpcHQuUXVpdCAxDQogIFdTY3JpcHQu
    echo RWNobyAiVE9UQUxfQllURVM9IiZGb3JtYXROdW1iZXIodG90YWxCeXRlcywwLC0xLDAsMCkNCiAg
    echo V1NjcmlwdC5FY2hvICJDQU5ESURBVEVfQllURVM9IiZGb3JtYXROdW1iZXIoY2FuZGlkYXRlQnl0
    echo ZXMsMCwtMSwwLDApDQogIFdTY3JpcHQuRWNobyAiRVhDTFVERURfQllURVM9IiZGb3JtYXROdW1i
    echo ZXIoZXhjbHVkZWRCeXRlcywwLC0xLDAsMCkNCiAgV1NjcmlwdC5FY2hvICJSRVBBUlNFX1NLSVBQ
    echo RUQ9IiZGb3JtYXROdW1iZXIobGlua0NvdW50LDAsLTEsMCwwKQ0KICBXU2NyaXB0LlF1aXQgMA0K
    echo IEVuZCBJZg0KIFdTY3JpcHQuRWNobyAiU0NBTk5FRD0iJnNjYW5uZWQNCiAgV1NjcmlwdC5FY2hv
    echo ICJFTElHSUJMRT0iJmVsaWdpYmxlDQogIFdTY3JpcHQuRWNobyAiREVMRVRFRD0iJmRlbGV0ZWQN
    echo CiAgV1NjcmlwdC5FY2hvICJGQUlMRUQ9IiZmYWlsZWQNCiAgV1NjcmlwdC5FY2hvICJTS0lQUEVE
    echo PSImc2tpcHBlZA0KICBXU2NyaXB0LkVjaG8gIkZSRUVEX01CPSImRG90TnVtKGZyZWVkLzEwNDg1
    echo NzYsMSkNCiAgSWYgZmFpbGVkPjAgVGhlbiBXU2NyaXB0LlF1aXQgMQ0KIENhc2UgRWxzZQ0KICBX
    echo U2NyaXB0LlF1aXQgMg0KRW5kIFNlbGVjdA0K
)
certutil -f -decode "%CLEAN_HELPER_B64%" "%CLEAN_HELPER%" >nul 2>&1
set "HELPER_RC=!ERRORLEVEL!"
del /q "%CLEAN_HELPER_B64%" >nul 2>&1
if not "!HELPER_RC!"=="0" (
    call :Log "[HELPER] Decodifica fallita RC=!HELPER_RC!."
    exit /b 1
)
call :VerifyCleanupHelperHash
if errorlevel 1 (
    call :Log "[HELPER] Integrita SHA256 non valida: esecuzione rifiutata."
    exit /b 1
)
cscript //nologo "%CLEAN_HELPER%" filemb1 "%CLEAN_HELPER%" >nul 2>&1
if errorlevel 1 (
    call :Log "[HELPER] Smoke test fallito."
    exit /b 1
)
set "CLEAN_HELPER_READY=YES"
exit /b 0
:VerifyCleanupHelperHash
if not exist "%CLEAN_HELPER%" exit /b 1
certutil -hashfile "%CLEAN_HELPER%" SHA256 2>nul | findstr /I /C:"d9a0f3ba83d27117a80339e10519f6953a488d9047a967679dcf88ca53b5d068" >nul
if errorlevel 1 exit /b 1
exit /b 0
:CLEAN_COMPONENT_STORE
cls
echo ================================================================
echo              ANALISI / PULIZIA WINSXS
echo ================================================================
echo.
echo WinSxS non viene mai cancellata manualmente e /ResetBase non si usa.
echo.
call :CollectCleanupState
echo Component Store ^(CheckHealth^): !CLEAN_COMP_HEALTH!
echo Riavvio sistema/servicing       : !CLEAN_REBOOT_PENDING!
echo.
if /I not "!CLEAN_REBOOT_PENDING!"=="NO" (
    echo [BLOCCATO] Completa prima il riavvio sistema/servicing pendente.
    pause
    goto :SMART_CLEANUP_MENU
)
call :GetComponentHealthQuick
if errorlevel 1 (set "CLEAN_COMP_HEALTH=UNKNOWN") else (set "CLEAN_COMP_HEALTH=!COMP_HEALTH!")
if /I "!COMP_RESTART_NEEDED!"=="YES" (echo [BLOCCATO] DISM richiede riavvio.& pause& goto :SMART_CLEANUP_MENU)
if /I not "!CLEAN_COMP_HEALTH!"=="Healthy" (
    echo [VERIFICA] CheckHealth non e' HEALTHY. Confermo con ScanHealth prima di bloccare.
    call :GetComponentHealthDeep
    if errorlevel 1 (
        echo [BLOCCATO] ScanHealth non conclusivo. Nessuna pulizia WinSxS viene eseguita.
        pause
        goto :SMART_CLEANUP_MENU
    )
    if /I not "!COMP_RESTART_NEEDED!"=="NO" (echo [BLOCCATO] Stato riavvio DISM non sicuro.& pause& goto :SMART_CLEANUP_MENU)
    if /I "!COMP_HEALTH!"=="HEALTHY" set "CLEAN_COMP_HEALTH=Healthy"
    if /I "!COMP_HEALTH!"=="REPAIRABLE" set "CLEAN_COMP_HEALTH=Repairable"
    if /I "!COMP_HEALTH!"=="NONREPAIRABLE" set "CLEAN_COMP_HEALTH=NonRepairable"
    echo Stato confermato da ScanHealth: !CLEAN_COMP_HEALTH!
)
if /I "!CLEAN_COMP_HEALTH!"=="Repairable" (
    echo [BLOCCATO] Component Store REPAIRABLE confermato da ScanHealth.
    echo Prima va riparato con DISM /RestoreHealth.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!CLEAN_COMP_HEALTH!"=="Healthy" (
    echo [BLOCCATO] Stato non Healthy o non determinabile.
    pause
    goto :SMART_CLEANUP_MENU
)
set "WINREPORT=%WURA_WORKDIR%\WURA_WinSxS_%RANDOM%_%RANDOM%.txt"
DISM.exe /Online /Cleanup-Image /AnalyzeComponentStore /English >"%WINREPORT%" 2>&1
set "WIN_ANALYZE_RC=!ERRORLEVEL!"
type "%WINREPORT%"
if not "!WIN_ANALYZE_RC!"=="0" (
    echo [ERRORE] AnalyzeComponentStore fallito RC=!WIN_ANALYZE_RC!.
    call :Log "[AnalyzeComponentStore] RC=!WIN_ANALYZE_RC!."
    del /q "%WINREPORT%" >nul 2>&1
    pause
    goto :SMART_CLEANUP_MENU
)
call :ReadWinSxSReport "!WINREPORT!" WIN_BEFORE
set "WIN_CLEAN_RECOMMENDATION=!WIN_BEFORE_RECOMMENDATION!"
del /q "%WINREPORT%" >nul 2>&1
if /I "!WIN_CLEAN_RECOMMENDATION!"=="NO" (
    echo [OK] DISM non raccomanda pulizia.
    pause
    goto :SMART_CLEANUP_MENU
)
if /I not "!WIN_CLEAN_RECOMMENDATION!"=="YES" (
    echo [BLOCCATO] Impossibile leggere la raccomandazione DISM.
    echo Nessuna pulizia WinSxS viene avviata su output non riconosciuto.
    call :Log "[AnalyzeComponentStore] Recommendation UNKNOWN - no cleanup."
    pause
    goto :SMART_CLEANUP_MENU
)
echo [CONSIGLIATO DA DISM] DISM /Online /Cleanup-Image /StartComponentCleanup
choice /C SN /N /M "Eseguire? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :SMART_CLEANUP_MENU
rem La lunga analisi WinSxS puo' aver cambiato lo stato servicing.
call :GetRebootPending
if /I not "!PENDING_REBOOT!"=="NO" (
    echo [BLOCCATO] Dopo l'analisi risulta un riavvio pendente o non verificabile.
    call :Log "[StartComponentCleanup] BLOCKED_BY_REBOOT Reboot=!PENDING_REBOOT! Source=!PENDING_REBOOT_SOURCE!."
    pause
    goto :SMART_CLEANUP_MENU
)
DISM.exe /Online /Cleanup-Image /StartComponentCleanup
set "WIN_CLEAN_RC=!ERRORLEVEL!"
call :Log "[StartComponentCleanup] RC=!WIN_CLEAN_RC!."
if "!WIN_CLEAN_RC!"=="3010" (
    call :Log "[StartComponentCleanup POST] Execution=SUCCESS Health=UNKNOWN Benefit=INDETERMINATE Reboot=YES."
    echo [OK] StartComponentCleanup completato; e' richiesto un riavvio.
    echo Il controllo post-pulizia viene rimandato a dopo il riavvio.
    pause
    goto :SMART_CLEANUP_MENU
)
if not "!WIN_CLEAN_RC!"=="0" (
    echo [ERRORE] StartComponentCleanup fallito RC=!WIN_CLEAN_RC!.
    pause
    goto :SMART_CLEANUP_MENU
)
echo [OK] StartComponentCleanup completato ^(RC=0^). Verifica post-operazione in corso.
call :GetRebootPending
set "WIN_POST_REBOOT_RC=!ERRORLEVEL!"
if not "!WIN_POST_REBOOT_RC!"=="0" goto :WIN_POST_DEFERRED
if /I not "!PENDING_REBOOT!"=="NO" goto :WIN_POST_DEFERRED
echo.
echo ------------------------------------------------
echo CONTROLLO POST-PULIZIA
echo ------------------------------------------------
call :GetComponentHealthQuick
set "WIN_POST_HEALTH_RC=!ERRORLEVEL!"
if not "!WIN_POST_HEALTH_RC!"=="0" goto :WIN_POST_DEFERRED
if /I not "!COMP_RESTART_NEEDED!"=="NO" goto :WIN_POST_DEFERRED
set "POST_COMP_HEALTH=!COMP_HEALTH!"
if /I not "!POST_COMP_HEALTH!"=="HEALTHY" (
    echo [VERIFICA] CheckHealth post-pulizia = !POST_COMP_HEALTH!. Confermo con ScanHealth...
    call :GetComponentHealthDeep
    if errorlevel 1 (
        set "POST_COMP_HEALTH=UNKNOWN"
    ) else (
        set "POST_COMP_HEALTH=!COMP_HEALTH!"
    )
)
if /I not "!COMP_RESTART_NEEDED!"=="NO" goto :WIN_POST_DEFERRED
call :GetRebootPending
if errorlevel 1 goto :WIN_POST_DEFERRED
if /I not "!PENDING_REBOOT!"=="NO" goto :WIN_POST_DEFERRED
echo Component Store post-pulizia: !POST_COMP_HEALTH!
call :Log "[StartComponentCleanup POST] Health=!POST_COMP_HEALTH!."
if /I not "!POST_COMP_HEALTH!"=="HEALTHY" (
    echo [AVVISO] Stato post-pulizia non HEALTHY. Non viene proposta una seconda pulizia.
    echo Usa [7] per esportare la diagnostica prima di altre operazioni.
    pause
    goto :SMART_CLEANUP_MENU
)
echo.
echo Analisi DISM post-pulizia ^(informativa, nessuna seconda esecuzione automatica^)...
set "WINPOST=%WURA_WORKDIR%\WURA_WinSxS_Post_%RANDOM%_%RANDOM%.txt"
DISM.exe /Online /Cleanup-Image /AnalyzeComponentStore /English >"%WINPOST%" 2>&1
set "WIN_POST_RC=!ERRORLEVEL!"
type "%WINPOST%"
call :Log "[AnalyzeComponentStore POST] RC=!WIN_POST_RC!."
if "!WIN_POST_RC!"=="0" (
    call :ReadWinSxSReport "!WINPOST!" WIN_AFTER
) else (
    for %%K in (SIZE BYTES PACKAGES RECOMMENDATION) do set "WIN_AFTER_%%K=UNKNOWN"
    echo [AVVISO] Analisi post-pulizia non completata RC=!WIN_POST_RC!.
)
del /q "%WINPOST%" >nul 2>&1
call :GetRebootPending
if errorlevel 1 goto :WIN_POST_DEFERRED
if /I not "!PENDING_REBOOT!"=="NO" goto :WIN_POST_DEFERRED
set "WIN_DELTA=INDETERMINATE"
if not "!WIN_BEFORE_BYTES!"=="UNKNOWN" if not "!WIN_AFTER_BYTES!"=="UNKNOWN" (
    "%PS%" -NoProfile -NonInteractive -Command "if([decimal]$env:WIN_AFTER_BYTES -lt [decimal]$env:WIN_BEFORE_BYTES){exit 10};if([decimal]$env:WIN_AFTER_BYTES -eq [decimal]$env:WIN_BEFORE_BYTES){exit 11};exit 12" >nul 2>&1
    set "WIN_COMPARE_RC=!ERRORLEVEL!"
    if "!WIN_COMPARE_RC!"=="10" set "WIN_DELTA=DECREASED"
    if "!WIN_COMPARE_RC!"=="11" set "WIN_DELTA=UNCHANGED"
    if "!WIN_COMPARE_RC!"=="12" set "WIN_DELTA=INCREASED"
)
echo Dimensione DISM prima/dopo: !WIN_BEFORE_SIZE! / !WIN_AFTER_SIZE!
echo Pacchetti recuperabili prima/dopo: !WIN_BEFORE_PACKAGES! / !WIN_AFTER_PACKAGES!
if "!WIN_DELTA!"=="DECREASED" echo [INFO] La dimensione riportata da DISM e' diminuita.
if "!WIN_DELTA!"=="UNCHANGED" echo [INFO] Nessuna riduzione misurabile nella dimensione arrotondata da DISM.
if "!WIN_DELTA!"=="INCREASED" echo [INFO] La dimensione riportata da DISM e' aumentata.
if "!WIN_DELTA!"=="INDETERMINATE" echo [INFO] Beneficio non determinabile dai rapporti DISM.
echo Raccomandazione DISM dopo la pulizia: !WIN_AFTER_RECOMMENDATION!
echo Spazio su disco attribuibile alla pulizia: non misurato. Riavvio pendente: NO.
call :Log "[StartComponentCleanup POST] Execution=SUCCESS Health=!POST_COMP_HEALTH! Benefit=!WIN_DELTA! Before=!WIN_BEFORE_SIZE! After=!WIN_AFTER_SIZE! PackagesBefore=!WIN_BEFORE_PACKAGES! PackagesAfter=!WIN_AFTER_PACKAGES! Recommendation=!WIN_AFTER_RECOMMENDATION! Reboot=NO."
echo.
echo [INFO] La v0.3.11 non propone una seconda StartComponentCleanup nello stesso ciclo.
pause
goto :SMART_CLEANUP_MENU

:ReadWinSxSReport
for %%K in (SIZE BYTES PACKAGES RECOMMENDATION) do set "%~2_%%K=UNKNOWN"
set "WURA_WIN_REPORT=%~1"
set "WURA_WIN_RESULT=%WURA_WORKDIR%\WinSxSFields.tmp"
del /q "!WURA_WIN_RESULT!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$t=[IO.File]::ReadAllText($env:WURA_WIN_REPORT);$c=[Globalization.CultureInfo]::InvariantCulture;$m=@{B=1;KB=1KB;MB=1MB;GB=1GB;TB=1TB};$o=@();$size=[regex]::Matches($t,'(?im)^[ \t]*Actual Size of Component Store[ \t]*:[ \t]*([0-9]{1,10}(?:\.[0-9]{1,4})?)[ \t]+(B|KB|MB|GB|TB)[ \t]*\r?$');if($size.Count -eq 1){$v=$size[0].Groups[1].Value;$u=$size[0].Groups[2].Value.ToUpperInvariant();$o+=('SIZE='+$v+' '+$u);$o+=('BYTES='+([decimal]::Parse($v,$c)*$m[$u]).ToString($c))};$p=[regex]::Matches($t,'(?im)^[ \t]*Number of Reclaimable Packages[ \t]*:[ \t]*([0-9]{1,9})[ \t]*\r?$');if($p.Count -eq 1){$o+=('PACKAGES='+$p[0].Groups[1].Value)};$r=[regex]::Matches($t,'(?im)^[ \t]*Component Store Cleanup Recommended[ \t]*:[ \t]*(Yes|No)[ \t]*\r?$');if($r.Count -eq 1 -and [regex]::Matches($t,'(?im)^[ \t]*Component Store Cleanup Recommended[ \t]*:').Count -eq 1){$o+=('RECOMMENDATION='+$r[0].Groups[1].Value.ToUpperInvariant())};[IO.File]::WriteAllLines($env:WURA_WIN_RESULT,[string[]]$o,[Text.Encoding]::ASCII);exit 0}catch{exit 1}" 2>>"%LOG%"
if not errorlevel 1 if exist "!WURA_WIN_RESULT!" for /f "usebackq tokens=1,* delims==" %%A in ("!WURA_WIN_RESULT!") do set "%~2_%%A=%%B"
del /q "!WURA_WIN_RESULT!" >nul 2>&1
exit /b 0

:WIN_POST_DEFERRED
echo [AVVISO] Pulizia eseguita; verifica finale rinviata o non conclusiva.
echo Non ripetere la pulizia automaticamente.
call :Log "[StartComponentCleanup POST] Execution=SUCCESS Benefit=INDETERMINATE Reboot=!PENDING_REBOOT! Health=!COMP_HEALTH! Restart=!COMP_RESTART_NEEDED!."
pause
goto :SMART_CLEANUP_MENU

:OPEN_STORAGE_WER
cls
echo ================================================================
echo              FILE TEMPORANEI / ARCHIVIAZIONE
echo ================================================================
echo.
echo Apri Archiviazione Windows per gestire manualmente dump/minidump.
echo Il BAT non cancella MEMORY.DMP o Minidump.
echo.
start "" "ms-settings:storagesense"
pause
goto :CLEAN_ERROR_REPORTS
:OPEN_STORAGE_CLEANUP
cls
echo ================================================================
echo              FILE TEMPORANEI / ARCHIVIAZIONE
echo ================================================================
echo.
echo Usa Windows per Cestino, Windows.old, dump, miniature e altre
echo categorie temporanee non cancellate automaticamente dal BAT.
echo.
start "" "ms-settings:storagesense"
pause
goto :SMART_CLEANUP_MENU

:ReadSystemFreeSpace
set "%~1=UNKNOWN"
set "WURA_FREE_PROBE=%WURA_WORKDIR%\FreeSpace.tmp"
del /q "!WURA_FREE_PROBE!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';try{$d=[IO.DriveInfo]::new($env:SystemDrive+'\');[IO.File]::WriteAllText($env:WURA_FREE_PROBE,$d.TotalFreeSpace.ToString([Globalization.CultureInfo]::InvariantCulture),[Text.Encoding]::ASCII);exit 0}catch{exit 1}" 2>>"%LOG%"
if not errorlevel 1 if exist "!WURA_FREE_PROBE!" set /p "%~1="<"!WURA_FREE_PROBE!"
del /q "!WURA_FREE_PROBE!" >nul 2>&1
exit /b 0

:ShowSystemFreeChange
set "WURA_FREE_START=%~1"
call :ReadSystemFreeSpace WURA_FREE_END
if "!WURA_FREE_START!"=="UNKNOWN" (echo Variazione dello spazio libero: non determinabile.& exit /b 0)
if "!WURA_FREE_END!"=="UNKNOWN" (echo Variazione dello spazio libero: non determinabile.& exit /b 0)
"%PS%" -NoProfile -NonInteractive -Command "$c=[Globalization.CultureInfo]::InvariantCulture;$start=[decimal]$env:WURA_FREE_START;$end=[decimal]$env:WURA_FREE_END;Write-Output ('Volume '+$env:SystemDrive+' - libero prima/dopo: '+($start/1GB).ToString('0.000',$c)+' / '+($end/1GB).ToString('0.000',$c)+' GB. Saldo osservato: '+(($end-$start)/1MB).ToString('+0.000;-0.000;0.000',$c)+' MB.')"
echo Il saldo include le altre attivita del sistema sul volume.
call :Log "[CLEAN SPACE] Volume=!SystemDrive! FreeBeforeBytes=!WURA_FREE_START! FreeAfterBytes=!WURA_FREE_END!."
exit /b 0

:MICROSOFT_TOOLS
cls
echo ================================================================
echo              STRUMENTI MICROSOFT / RIPRISTINO
echo ================================================================
echo.
echo   [1] Apri Windows Update
echo   [2] Apri Risoluzione dei problemi
echo   [3] Apri Ripristino Windows 11
echo   [4] Checklist Microsoft
echo   [5] Torna al menu
echo.
choice /C 12345 /N /M "Seleziona [1-5]: "
if !ERRORLEVEL! LSS 1 goto :MICROSOFT_TOOLS
if !ERRORLEVEL! GTR 5 goto :MICROSOFT_TOOLS
if errorlevel 5 goto :MENU
if errorlevel 4 goto :MICROSOFT_CHECKLIST
if errorlevel 3 goto :OPEN_RECOVERY
if errorlevel 2 goto :OPEN_TROUBLESHOOT
if errorlevel 1 goto :OPEN_WU

:OPEN_WU
start "" "ms-settings:windowsupdate"
goto :MICROSOFT_TOOLS

:OPEN_TROUBLESHOOT
start "" "ms-settings:troubleshoot"
echo.
echo Su Windows 11 Microsoft consiglia anche lo strumento automatizzato
echo Windows Update nell'app Richiesta supporto / Get Help.
echo.
pause
goto :MICROSOFT_TOOLS

:OPEN_RECOVERY
if !BUILDNUM! LSS 22000 (
    echo.
    echo [INFO] "Correggi problemi usando Windows Update" e' per Windows 11.
    echo.
    pause
    goto :MICROSOFT_TOOLS
)
start "" "ms-settings:recovery"
echo.
echo Cerca "Correggi i problemi usando Windows Update" ^> "Reinstalla ora".
echo Reinstalla la stessa versione e mantiene app, file e impostazioni.
echo.
pause
goto :MICROSOFT_TOOLS

:MICROSOFT_CHECKLIST
cls
echo ================================================================
echo                    CHECKLIST MICROSOFT
echo ================================================================
echo.
echo   1. Riavviare il PC.
echo   2. Controllare Internet; disabilitare temporaneamente VPN.
echo   3. Controllare lo spazio libero; per aggiornamenti importanti
echo      mantenere un buon margine ^(es. 20 GB o piu'^), ma il requisito varia.
echo   4. Scollegare dischi USB, dock e hardware non essenziale.
echo   5. Verificare driver/Gestione dispositivi.
echo   6. Se necessario, sospendere temporaneamente antivirus/firewall
echo      di terze parti e riattivarli subito dopo il test.
echo   7. In caso di conflitti software, provare un avvio pulito.
echo   8. Eseguire lo strumento Windows Update di risoluzione problemi.
echo   9. Eseguire DISM + SFC.
echo  10. Windows 11: se i problemi persistono, valutare come opzione
echo      di reinstallazione meno invasiva "Correggi problemi usando Windows Update".
echo.
echo Il BAT non disattiva automaticamente antivirus/firewall e non
echo modifica driver o criteri amministrativi.
echo.
pause
goto :MICROSOFT_TOOLS

:EXPORT_DIAGNOSTICS
cls
echo ================================================================
echo               ESPORTA DIAGNOSTICA WINDOWS UPDATE
echo ================================================================
echo.
echo [PRIVACY] I log completi possono contenere nomi PC/utente, IP,
echo proxy, percorsi e altri dati personali. Verificare prima di condividere.
echo.
echo   [1] Esportazione completa ^(log originali, dati sensibili possibili^)
echo   [2] Riepilogo ridotto ^(senza log integrali o indirizzi IP^)
echo   [0] Annulla
echo.
choice /C 120 /N /M "Scegli [1,2,0]: "
if !ERRORLEVEL! LSS 1 goto :MENU
if !ERRORLEVEL! GTR 3 goto :MENU
if errorlevel 3 goto :MENU
if errorlevel 2 goto :EXPORT_REDUCED
echo.
choice /C SN /N /M "Confermi l'esportazione COMPLETA? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :MENU
call :PrepareExportFolder
if errorlevel 1 (
    pause
    goto :MENU
)
set "EXPORT_ERRORS=0"
echo.
echo [1/7] Event log...
wevtutil epl "Microsoft-Windows-WindowsUpdateClient/Operational" "!EXPORTDIR!\WindowsUpdateClient_Operational.evtx" /ow:true >nul 2>&1
if errorlevel 1 (
    >"!EXPORTDIR!\WindowsUpdateClient_Operational_ERROR.txt" echo Esportazione Event Log non riuscita.
    set /a EXPORT_ERRORS+=1
)
echo [2/7] WindowsUpdate.log...
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{$ErrorActionPreference='Stop';Get-WindowsUpdateLog -LogPath ($env:EXPORTDIR+'\WindowsUpdate.log')|Out-Null;exit 0}catch{[IO.File]::WriteAllText($env:EXPORTDIR+'\WindowsUpdateLog_ERROR.txt',$_.Exception.Message);exit 1}" >nul 2>&1
    if errorlevel 1 set /a EXPORT_ERRORS+=1
) else (
    >"!EXPORTDIR!\WindowsUpdateLog_ERROR.txt" echo Windows PowerShell non disponibile.
    set /a EXPORT_ERRORS+=1
)
echo [3/7] CBS / DISM...
if exist "%SystemRoot%\Logs\CBS\CBS.log" (
    copy /y "%SystemRoot%\Logs\CBS\CBS.log" "!EXPORTDIR!\CBS.log" >nul 2>&1
    if errorlevel 1 set /a EXPORT_ERRORS+=1
) else (
    >"!EXPORTDIR!\CBS_NOT_FOUND.txt" echo CBS.log non presente.
)
if exist "%SystemRoot%\Logs\DISM\dism.log" (
    copy /y "%SystemRoot%\Logs\DISM\dism.log" "!EXPORTDIR!\DISM.log" >nul 2>&1
    if errorlevel 1 set /a EXPORT_ERRORS+=1
) else (
    >"!EXPORTDIR!\DISM_NOT_FOUND.txt" echo dism.log non presente.
)
echo [4/7] Servizi...
set "EXPORT_SERVICE_ERRORS=0"
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$p=$env:EXPORTDIR+'\Services.txt';'=== SERVIZI WINDOWS UPDATE ==='|Out-File -LiteralPath $p -Encoding utf8 -Width 500;$e=0;foreach($s in @('wuauserv','bits','cryptsvc','usosvc','WaaSMedicSvc')){''|Out-File -LiteralPath $p -Append -Encoding utf8;'=== '+$s+' / QUERY ==='|Out-File -LiteralPath $p -Append -Encoding utf8;(& sc.exe query $s 2>&1)|Out-File -LiteralPath $p -Append -Encoding utf8 -Width 500;if($LASTEXITCODE -ne 0){$e++};'=== '+$s+' / CONFIG ==='|Out-File -LiteralPath $p -Append -Encoding utf8;(& sc.exe qc $s 2>&1)|Out-File -LiteralPath $p -Append -Encoding utf8 -Width 500;if($LASTEXITCODE -ne 0){$e++}};exit ([Math]::Min($e,255))" >nul 2>&1
    set "EXPORT_SERVICE_ERRORS=!ERRORLEVEL!"
) else (
    >"!EXPORTDIR!\Services.txt" echo === SERVIZI WINDOWS UPDATE ===
    for %%S in (wuauserv bits cryptsvc usosvc WaaSMedicSvc) do (
        >>"!EXPORTDIR!\Services.txt" echo.
        >>"!EXPORTDIR!\Services.txt" echo === %%S / QUERY ===
        sc.exe query %%S >>"!EXPORTDIR!\Services.txt" 2>&1
        if errorlevel 1 set /a EXPORT_SERVICE_ERRORS+=1
        >>"!EXPORTDIR!\Services.txt" echo === %%S / CONFIG ===
        sc.exe qc %%S >>"!EXPORTDIR!\Services.txt" 2>&1
        if errorlevel 1 set /a EXPORT_SERVICE_ERRORS+=1
    )
)
if not "!EXPORT_SERVICE_ERRORS!"=="0" set /a EXPORT_ERRORS+=1
echo [5/7] Policy/rete...
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /s >"!EXPORTDIR!\WindowsUpdatePolicies.txt" 2>&1
if errorlevel 1 >"!EXPORTDIR!\WindowsUpdatePolicies.txt" echo Nessun criterio Windows Update rilevato.
netsh winhttp show proxy >"!EXPORTDIR!\WinHTTP_Proxy.txt" 2>&1
if errorlevel 1 set /a EXPORT_ERRORS+=1
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{(& (Join-Path $env:SystemRoot 'System32\ipconfig.exe') /all 2>&1)|Out-File -LiteralPath ($env:EXPORTDIR+'\IPConfig.txt') -Encoding utf8 -Width 500;exit $LASTEXITCODE}catch{exit 1}" >nul 2>&1
) else (
    ipconfig /all >"!EXPORTDIR!\IPConfig.txt" 2>&1
)
if errorlevel 1 set /a EXPORT_ERRORS+=1
echo [6/7] Pacchetti/hotfix...
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{(& dism.exe /Online /Get-Packages /Format:Table 2>&1)|Out-File -LiteralPath ($env:EXPORTDIR+'\DISM_Packages.txt') -Encoding utf8 -Width 500;exit $LASTEXITCODE}catch{exit 1}" >nul 2>&1
) else (
    DISM.exe /Online /Get-Packages /Format:Table >"!EXPORTDIR!\DISM_Packages.txt" 2>&1
)
if errorlevel 1 set /a EXPORT_ERRORS+=1
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{$ErrorActionPreference='Stop';Get-HotFix|Sort-Object InstalledOn -Descending|Format-Table -AutoSize|Out-String -Width 220|Out-File -LiteralPath ($env:EXPORTDIR+'\HotFixes.txt') -Encoding utf8 -Width 220;exit 0}catch{exit 1}" >nul 2>&1
    if errorlevel 1 set /a EXPORT_ERRORS+=1
) else (
    >"!EXPORTDIR!\HotFixes_ERROR.txt" echo Windows PowerShell non disponibile.
    set /a EXPORT_ERRORS+=1
)
echo [7/7] Sistema...
if exist "%PS%" (
    "%PS%" -NoProfile -ExecutionPolicy Bypass -Command "try{(& (Join-Path $env:SystemRoot 'System32\systeminfo.exe') 2>&1)|Out-File -LiteralPath ($env:EXPORTDIR+'\SystemInfo.txt') -Encoding utf8 -Width 500;exit $LASTEXITCODE}catch{exit 1}" >nul 2>&1
) else (
    systeminfo >"!EXPORTDIR!\SystemInfo.txt" 2>&1
)
if errorlevel 1 set /a EXPORT_ERRORS+=1
call :Log "[EXPORT] Raccolta completata. Destinazione=!EXPORTDIR! ErroriComandi=!EXPORT_ERRORS!."
if exist "%LOG%" (
    copy /y "%LOG%" "!EXPORTDIR!\WURA_Session.log" >nul 2>&1
    if errorlevel 1 set /a EXPORT_ERRORS+=1
)
rem Verifica fisica dopo l'esportazione: non basta il codice di uscita del comando.
set "EXPORT_VERIFY_ERRORS=0"
set "EXPORT_VERIFY_OK=0"
set "EXPORT_VERIFY_OPTIONAL=0"
>"!EXPORTDIR!\ExportManifest.txt" echo NomeFile;Stato;Byte
call :VerifyExportFile "WindowsUpdateClient_Operational.evtx" "REQUIRED"
call :VerifyExportFile "WindowsUpdate.log" "REQUIRED"
if exist "%SystemRoot%\Logs\CBS\CBS.log" (
    call :VerifyExportFile "CBS.log" "REQUIRED"
) else (
    call :VerifyExportFile "CBS.log" "OPTIONAL"
)
if exist "%SystemRoot%\Logs\DISM\dism.log" (
    call :VerifyExportFile "DISM.log" "REQUIRED"
) else (
    call :VerifyExportFile "DISM.log" "OPTIONAL"
)
call :VerifyExportFile "Services.txt" "REQUIRED"
call :VerifyExportFile "WindowsUpdatePolicies.txt" "REQUIRED"
call :VerifyExportFile "WinHTTP_Proxy.txt" "REQUIRED"
call :VerifyExportFile "IPConfig.txt" "REQUIRED"
call :VerifyExportFile "DISM_Packages.txt" "REQUIRED"
call :VerifyExportFile "HotFixes.txt" "REQUIRED"
call :VerifyExportFile "SystemInfo.txt" "REQUIRED"
call :VerifyExportFile "WURA_Session.log" "REQUIRED"
rem I file *_ERROR.txt restano disponibili per spiegare gli errori dei comandi.
>"!EXPORTDIR!\ExportSummary.txt" echo Modalita: COMPLETA
>>"!EXPORTDIR!\ExportSummary.txt" echo Errori comandi di raccolta: !EXPORT_ERRORS!
>>"!EXPORTDIR!\ExportSummary.txt" echo File presenti non vuoti: !EXPORT_VERIFY_OK!
>>"!EXPORTDIR!\ExportSummary.txt" echo File mancanti o vuoti: !EXPORT_VERIFY_ERRORS!
>>"!EXPORTDIR!\ExportSummary.txt" echo File sorgente facoltativi assenti: !EXPORT_VERIFY_OPTIONAL!
>>"!EXPORTDIR!\ExportSummary.txt" echo Errori query servizi: !EXPORT_SERVICE_ERRORS!
>>"!EXPORTDIR!\ExportSummary.txt" echo Errori storici Windows: NON VALUTATI DA QUESTO RIEPILOGO
>>"!EXPORTDIR!\ExportSummary.txt" echo Nota: un export corretto non significa che Windows sia privo di errori.
>>"!EXPORTDIR!\ExportSummary.txt" echo Generato: %DATE% %TIME%
if not exist "!EXPORTDIR!\ExportSummary.txt" set /a EXPORT_VERIFY_ERRORS+=1
if exist "!EXPORTDIR!\ExportSummary.txt" for %%F in ("!EXPORTDIR!\ExportSummary.txt") do if "%%~zF"=="0" set /a EXPORT_VERIFY_ERRORS+=1
"%PS%" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';try{$rows=[IO.File]::ReadAllLines((Join-Path $env:EXPORTDIR 'ExportManifest.txt'));$names=@('WindowsUpdateClient_Operational.evtx','WindowsUpdate.log','CBS.log','DISM.log','Services.txt','WindowsUpdatePolicies.txt','WinHTTP_Proxy.txt','IPConfig.txt','DISM_Packages.txt','HotFixes.txt','SystemInfo.txt','WURA_Session.log');if($rows.Count -ne ($names.Count+1) -or $rows[0] -cne 'NomeFile;Stato;Byte'){throw 'Schema'};for($i=0;$i -lt $names.Count;$i++){$f=Get-Item -LiteralPath (Join-Path $env:EXPORTDIR $names[$i]) -ErrorAction SilentlyContinue;$row=$rows[$i+1].Split(';');if($row.Count -ne 3 -or $row[0] -cne $names[$i]){throw 'Nome'};if($null -eq $f){if($row[1] -cnotin @('MISSING','SOURCE_ABSENT') -or $row[2] -cne '0'){throw 'Assente'}}else{$expected=if($f.Length -eq 0){'EMPTY'}else{'OK'};if($f.PSIsContainer -or $row[1] -cne $expected -or $row[2] -cne [string]$f.Length){throw 'Dimensione'}}};exit 0}catch{exit 1}" 2>>"%LOG%"
if errorlevel 1 (
    set /a EXPORT_VERIFY_ERRORS+=1
    >>"!EXPORTDIR!\ExportSummary.txt" echo Integrita manifest: FALLITA
) else (
    >>"!EXPORTDIR!\ExportSummary.txt" echo Integrita manifest: VERIFICATA
)
echo.
set /a EXPORT_TOTAL_ERRORS=EXPORT_ERRORS+EXPORT_VERIFY_ERRORS
if !EXPORT_TOTAL_ERRORS! EQU 0 (
    echo [OK] Raccolta e presenza/dimensione dei file esportati verificate.
) else (
    echo [AVVISO] Comandi con errore: !EXPORT_ERRORS! - file mancanti/vuoti: !EXPORT_VERIFY_ERRORS!.
    echo Controlla ExportSummary.txt, ExportManifest.txt e i file *_ERROR.txt.
)
echo [NOTA] Il manifest non verifica il formato interno o la completezza semantica dei log.
echo [NOTA] Questo risultato NON certifica l'assenza di errori storici Windows.
echo Microsoft Support puo' richiedere anche una raccolta TSS separata.
call :Log "[EXPORT] COMPLETATA. Destinazione=!EXPORTDIR! ErroriComandi=!EXPORT_ERRORS! ErroriFile=!EXPORT_VERIFY_ERRORS!."
rem Log esportato e verificato. Non sovrascriverlo dopo la verifica finale.
echo.
pause
goto :MENU

:PrepareExportFolder
set "EXPORTDIR="
if not exist "%PS%" exit /b 1
set "WURA_EXPORT_LOCATION=%WURA_WORKDIR%\ExportLocation.tmp"
del /q "!WURA_EXPORT_LOCATION!" >nul 2>&1
"%PS%" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';try{$id='Diagnostics_'+[Guid]::NewGuid().ToString('N');$p=Join-Path $env:APPDIR $id;if(Test-Path -LiteralPath $p){throw 'Collisione export'};[void][IO.Directory]::CreateDirectory($p);[IO.File]::WriteAllText($env:WURA_EXPORT_LOCATION,$id,[Text.Encoding]::ASCII);exit 0}catch{exit 1}" 2>>"%LOG%"
if errorlevel 1 goto :EXPORT_FOLDER_ERROR
if not exist "!WURA_EXPORT_LOCATION!" goto :EXPORT_FOLDER_ERROR
set "WURA_EXPORT_NAME="
set /p "WURA_EXPORT_NAME="<"!WURA_EXPORT_LOCATION!"
del /q "!WURA_EXPORT_LOCATION!" >nul 2>&1
if not defined WURA_EXPORT_NAME goto :EXPORT_FOLDER_ERROR
"%PS%" -NoProfile -NonInteractive -Command "if($env:WURA_EXPORT_NAME -cmatch '^Diagnostics_[0-9a-f]{32}$'){exit 0};exit 1" >nul 2>&1
if errorlevel 1 goto :EXPORT_FOLDER_ERROR
set "EXPORTDIR=!APPDIR!\!WURA_EXPORT_NAME!"
if not exist "!EXPORTDIR!\" goto :EXPORT_FOLDER_ERROR
echo Destinazione protetta: !EXPORTDIR!
echo Per copiare i file usa un prompt amministrativo.
exit /b 0

:EXPORT_FOLDER_ERROR
del /q "!WURA_EXPORT_LOCATION!" >nul 2>&1
set "EXPORTDIR="
echo [ERRORE] Impossibile creare la cartella diagnostica protetta.
call :Log "[EXPORT] Creazione cartella fallita."
exit /b 1

:VerifyExportFile
rem Il nome viene passato dal codice, mai dall'utente.
set "VERIFY_NAME=%~1"
set "VERIFY_EXPECT=%~2"
set "VERIFY_STATUS=MISSING"
set "VERIFY_BYTES=0"
if exist "!EXPORTDIR!\!VERIFY_NAME!" (
    for %%F in ("!EXPORTDIR!\!VERIFY_NAME!") do (
        set "VERIFY_BYTES=%%~zF"
        if "%%~zF"=="0" (set "VERIFY_STATUS=EMPTY") else (set "VERIFY_STATUS=OK")
    )
)
if /I "!VERIFY_STATUS!"=="MISSING" if /I "!VERIFY_EXPECT!"=="OPTIONAL" set "VERIFY_STATUS=SOURCE_ABSENT"
if /I "!VERIFY_STATUS!"=="OK" set /a EXPORT_VERIFY_OK+=1
if /I "!VERIFY_STATUS!"=="SOURCE_ABSENT" set /a EXPORT_VERIFY_OPTIONAL+=1
if /I "!VERIFY_STATUS!"=="EMPTY" set /a EXPORT_VERIFY_ERRORS+=1
if /I "!VERIFY_STATUS!"=="MISSING" set /a EXPORT_VERIFY_ERRORS+=1
>>"!EXPORTDIR!\ExportManifest.txt" echo !VERIFY_NAME!;!VERIFY_STATUS!;!VERIFY_BYTES!
if /I not "!VERIFY_STATUS!"=="OK" call :Log "[EXPORT CHECK] !VERIFY_NAME! Stato=!VERIFY_STATUS! Byte=!VERIFY_BYTES!."
exit /b 0

:EXPORT_REDUCED
echo.
echo [PRIVACY] Il riepilogo non copia log integrali, indirizzi IP,
echo nomi di PC/utente, proxy o percorsi locali.
echo Non garantisce anonimato assoluto: controlla comunque il file.
choice /C SN /N /M "Confermi il riepilogo RIDOTTO? [S=Si, N=No]: "
if not "!ERRORLEVEL!"=="1" goto :MENU
if not exist "%PS%" (
    echo [BLOCCATO] PowerShell 5.1 necessario per il riepilogo ridotto.
    pause
    goto :MENU
)
call :PrepareExportFolder
if errorlevel 1 (
    pause
    goto :MENU
)
echo [RIDOTTA] Rilevo i soli indicatori diagnostici...
call :CollectState >nul 2>&1
set "REDUCED_STATE_RC=!ERRORLEVEL!"
call :GetComponentHealthQuick >nul 2>&1
set "REDUCED_HEALTH_RC=!ERRORLEVEL!"
set "REDUCED_FINAL=!EXPORTDIR!\WURA_Summary_Reduced.txt"
set "REDUCED_TARGET=!EXPORTDIR!\WURA_Summary_Reduced.pending"
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';function S([string]$name){$v=[Environment]::GetEnvironmentVariable($name);$a=@('YES','NO','UNKNOWN','OK','PARZIALE','ATTENZIONE','INCONCLUSIVE','HEALTHY','REPAIRABLE','NONREPAIRABLE','Running','Stopped','Auto','Manual','Disabled','AVAILABLE','EMPTY','UNAVAILABLE','NON CONCLUSIVO');if($v -in $a){return $v};if($name -in @('WU_FAIL_COUNT','WU_EVENT_ERRORS_7D') -and $v -match '^\d{1,6}$'){return $v};return 'UNKNOWN'};$family=if($env:WINFAMILY -eq 'Windows 11'){'Windows 11'}elseif($env:WINFAMILY -eq 'Windows 10'){'Windows 10'}else{'UNKNOWN'};$diagnostic=if($env:STATE_COLLECTION -in @('COMPLETE','PARTIAL','FAILED')){$env:STATE_COLLECTION}else{'FAILED'};$health=if($env:REDUCED_HEALTH_RC -eq '0'){S 'COMP_HEALTH'}else{'UNKNOWN'};$probeErrors=[int]($env:REDUCED_STATE_RC -ne '0')+[int]($env:REDUCED_HEALTH_RC -ne '0');$lines=@('WURA - RIEPILOGO RIDOTTO','Modalita=SOLO_SINTESI',('RaccoltaStati='+$diagnostic),('Sistema='+$family),('ComponentStore='+$health),('RebootPending='+(S 'REBOOT_PENDING')),('DNS='+(S 'DNS_OK')),('TCP_Microsoft='+(S 'TCP_MS_OK')),('TCP_WindowsUpdate='+(S 'TCP_WU_OK')),('Servizio_WU='+(S 'WUA_STATE')),('Servizio_BITS='+(S 'BITS_STATE')),('Servizio_CryptSvc='+(S 'CRYPT_STATE')),('CronologiaWU='+(S 'WU_HISTORY_STATE')),('WU_Fallimenti_Ultimi20='+(S 'WU_FAIL_COUNT')),('Eventi_WU_Errori_7G='+(S 'WU_EVENT_ERRORS_7D')),('ErroriRaccolta='+[string]$probeErrors),'ErroriEsportazione=0','ErroriStoriciWindows=NON_DETERMINATI_DALLA_RACCOLTA','Nota: le anomalie nei log non coincidono con errori della raccolta.','Privacy: nessun log integrale, nome PC, utente, IP o proxy incluso.','Nota: rileggere prima di condividere; non e un report anonimo certificato.');[IO.File]::WriteAllLines($env:REDUCED_TARGET,$lines,[Text.Encoding]::UTF8);$read=[IO.File]::ReadAllLines($env:REDUCED_TARGET,[Text.Encoding]::UTF8);$required=@('Modalita','RaccoltaStati','Sistema','ComponentStore','RebootPending','DNS','TCP_Microsoft','TCP_WindowsUpdate','Servizio_WU','Servizio_BITS','Servizio_CryptSvc','CronologiaWU','WU_Fallimenti_Ultimi20','Eventi_WU_Errori_7G','ErroriRaccolta','ErroriEsportazione','ErroriStoriciWindows');if($read.Length -ne $lines.Length){throw 'Reduced report line count mismatch'};foreach($key in $required){$pat='^'+[regex]::Escape($key)+'=.+$';if(@($read | Where-Object {$_ -cmatch $pat}).Count -ne 1){throw ('Invalid reduced key '+$key)}};for($i=0;$i -lt $read.Length;$i++){if($read[$i] -cne $lines[$i]){throw 'Reduced report write mismatch'}};[IO.File]::Move($env:REDUCED_TARGET,$env:REDUCED_FINAL);exit 0" >nul 2>&1
set "REDUCED_EXPORT_RC=!ERRORLEVEL!"
set "REDUCED_FILE_OK=NO"
if "!REDUCED_EXPORT_RC!"=="0" if exist "!REDUCED_FINAL!" for %%F in ("!REDUCED_FINAL!") do if not "%%~zF"=="0" set "REDUCED_FILE_OK=YES"
if /I "!REDUCED_FILE_OK!"=="YES" (
    echo [OK] Riepilogo ridotto generato e verificato.
    echo File: !REDUCED_FINAL!
    if not "!REDUCED_STATE_RC!"=="0" echo [AVVISO] Alcune sonde non sono riuscite: controllare i valori UNKNOWN.
    if not "!REDUCED_HEALTH_RC!"=="0" echo [AVVISO] CheckHealth non conclusivo.
    call :Log "[EXPORT REDUCED] OK. StateRC=!REDUCED_STATE_RC! CheckHealthRC=!REDUCED_HEALTH_RC!."
) else (
    if exist "!REDUCED_TARGET!" del /q "!REDUCED_TARGET!" >nul 2>&1
    echo [ERRORE] Riepilogo ridotto assente, vuoto o con struttura non valida. Non condividere eventuali residui.
    call :Log "[EXPORT REDUCED] FAILED. PSRC=!REDUCED_EXPORT_RC! FileOK=!REDUCED_FILE_OK! StateRC=!REDUCED_STATE_RC! HealthRC=!REDUCED_HEALTH_RC!."
)
echo.
pause
goto :MENU

:InitSecureWorkspace
if not exist "%PS%" exit /b 1
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$s=[IO.File]::ReadAllText($env:SELF,[Text.Encoding]::ASCII);$nl=[Environment]::NewLine;$a=$nl+':WURA_'+'WORKSPACE_PAYLOAD'+$nl;$b=$nl+':WURA_'+'PS_PAYLOAD'+$nl;$i=$s.IndexOf($a,[StringComparison]::Ordinal);$j=$s.IndexOf($b,[StringComparison]::Ordinal);if($i -lt 0 -or $j -le $i){throw 'Workspace payload markers'};$start=$i+$a.Length;$code=$s.Substring($start,$j-$start+2);$sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($code)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()};if($actual -cne '9d9951634bb25fda2e821290c65a0a6fbdb28867054613ce978c6a1cd2ca071b'){throw 'Workspace payload SHA256 mismatch'};& ([ScriptBlock]::Create($code))}catch{Write-Host ('[WORKSPACE LOADER] '+$_.Exception.Message);exit 1}"
exit /b !ERRORLEVEL!

:WriteMutationIntent
set "WURA_J_TARGET=%~1"
set "WURA_J_ACTION=%~2"
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{if($env:WURA_J_TARGET -notmatch '^(SESSION|bits|wuauserv|cryptsvc|SD|CR|WU_DOWNLOAD)$' -or $env:WURA_J_ACTION -notmatch '^(OPEN|CLOSE|STOP_INTENT|RESTORE_INTENT|RENAME_INTENT|ROLLBACK_INTENT|CLEAN_INTENT|STOP_VERIFIED|RESTORE_VERIFIED|SERVICES_VERIFIED|RENAME_VERIFIED|RENAME_NOT_ATTEMPTED|RENAME_NOT_MOVED|ROLLBACK_VERIFIED|CLEAN_RESULT_OBSERVED|MENU_IDLE|MENU_BUSY)$'){throw 'Journal token'};$b=[Text.Encoding]::ASCII.GetBytes(([DateTime]::UtcNow.ToString('o')+' '+$env:WURA_J_TARGET+' '+$env:WURA_J_ACTION+' Stamp='+$env:RESETSTAMP+' InitialBITS='+$env:ORIG_BITS_RUNNING+' InitialWU='+$env:ORIG_WUA_RUNNING+' InitialCrypt='+$env:ORIG_CRYPT_RUNNING+' CacheBITS='+$env:BITS_WAS_RUNNING+' CacheWU='+$env:WUA_WAS_RUNNING+[Environment]::NewLine));$f=[IO.File]::Open($env:MUTATION_JOURNAL,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()};exit 0}catch{Write-Host ('[JOURNAL] '+$_.Exception.Message);exit 1}"
exit /b !ERRORLEVEL!

:ReleaseWorkspace
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$p=$env:WURA_ACTIVE;$a=[IO.File]::GetAttributes($p);if($a -band [IO.FileAttributes]::ReparsePoint){throw 'Lock reparse'};if([IO.File]::ReadAllText($p,[Text.Encoding]::ASCII) -cne $env:WURA_SESSION_ID){throw 'Lock owner mismatch'};[IO.File]::Delete($p);exit 0}catch{Write-Host ('[LOCK] '+$_.Exception.Message);exit 1}"
exit /b !ERRORLEVEL!

:Log
>>"%LOG%" echo [%DATE% %TIME%] %1
exit /b 0
:SCM_SELFTEST
rem Lab-only explicit service-control proof, never rename either cache.
echo ================================================================
echo TEST SCM NATIVO - SOLO VM WINDOWS 10 x64 CON SNAPSHOT
set "SCM_PROBE_RC=2"
echo Arresta normalmente BITS, Windows Update e CryptSvc, poi ripristina gli stati originali.
echo Nessuna rinomina cache, modifica registro o arresto forzato.
echo Chiudere Windows Update e verificare che non siano in corso installazioni.
choice /C SN /N /M "Snapshot utilizzabile e condizioni di test confermate? [S/N]: "
if not "!ERRORLEVEL!"=="1" goto :EXIT
call :GetRebootPending
if errorlevel 1 goto :SCM_TEST_BLOCKED
if /I not "!PENDING_REBOOT!"=="NO" goto :SCM_TEST_BLOCKED
if /I not "!PENDING_FILE_RENAME!"=="NO" goto :SCM_TEST_BLOCKED
call :MakeResetStamp
if errorlevel 1 goto :SCM_TEST_BLOCKED
call :WriteMutationIntent SESSION MENU_BUSY
if errorlevel 1 (set "WURA_RECOVERY_REQUIRED=YES"& goto :EXIT)
call :CacheIdentityAction SCM_PROBE >"%WORKFILE%" 2>&1
set "SCM_PROBE_RC=!ERRORLEVEL!"
type "%WORKFILE%" >>"%LOG%"
type "%WORKFILE%"
echo SCM_PROBE_RC=!SCM_PROBE_RC!
echo LOG: %LOG%
if not "!SCM_PROBE_RC!"=="0" if not "!SCM_PROBE_RC!"=="10" set "WURA_RECOVERY_REQUIRED=YES"
pause
goto :EXIT
:SCM_TEST_BLOCKED
echo [BLOCCATO] Condizioni preliminari non verificate. Nessun servizio modificato.
pause
goto :EXIT

:PROTECTED_SELFTEST
call :WriteMutationIntent SESSION MENU_BUSY
if errorlevel 1 exit /b 2
set "PROTECTED_REPORT=%LOGDIR%\ProtectedSelfTest.txt"
call :CacheIdentityAction PROTECTED_TEST >"!PROTECTED_REPORT!" 2>&1
set "PROTECTED_RC=!ERRORLEVEL!"
rem The proof file is diagnostic, but its owner must not be a non-elevated principal.
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';try{$p=$env:PROTECTED_REPORT;$at=[IO.File]::GetAttributes($p);if($at -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)){throw 'Unsafe proof file'};$a=Get-Acl -LiteralPath $p;$a.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $p -AclObject $a;exit 0}catch{Write-Host ('[PROTECTED PROOF] '+$_.Exception.Message);exit 2}"
if errorlevel 1 set "PROTECTED_RC=2"
type "!PROTECTED_REPORT!"
call :Log "[PROTECTED SELFTEST] RC=!PROTECTED_RC!."
call :WriteMutationIntent SESSION MENU_IDLE
if errorlevel 1 exit /b 2
call :WriteMutationIntent SESSION CLOSE
if errorlevel 1 exit /b 2
call :ReleaseWorkspace
if errorlevel 1 exit /b 2
exit /b !PROTECTED_RC!

:EXIT
call :Log "Chiusura. RecoveryRequired=!WURA_RECOVERY_REQUIRED!."
if /I "!WURA_RECOVERY_REQUIRED!"=="YES" (
    echo [ATTENZIONE] Blocco sessione conservato per revisione manuale.
    echo Sessione: !APPDIR!
    endlocal
    exit /b 1
)
del /q "%STATEFILE%" "%HISTORYFILE%" "%REBOOTDETAILFILE%" "%WORKFILE%" >nul 2>&1
call :WriteMutationIntent SESSION CLOSE
if errorlevel 1 exit /b 1
call :ReleaseWorkspace
if errorlevel 1 exit /b 1
if /I "!WURA_TEST_SCM!"=="YES" exit /b !SCM_PROBE_RC!
endlocal
exit /b 0

:DISM_PROTOCOL_SELFTEST
setlocal EnableExtensions DisableDelayedExpansion
set "WURA_TEST_SELF=%~f0"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS%" (
  echo [ERRORE] Windows PowerShell non disponibile.
  pause
  exit /b 1
)
echo WURA Standalone-RC15.2-dev6 - Test cumulativo DISM/SFC e reset simulati
echo Nessun DISM o SFC reale. Solo risposte fittizie. Non avviare come amministratore.
"%PS%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; try { $s=[IO.File]::ReadAllText($env:WURA_TEST_SELF); $m=':WURA_'+'PS_PAYLOAD'; $i=$s.IndexOf([Environment]::NewLine+$m+[Environment]::NewLine); if($i -lt 0){throw 'Payload assente'}; & ([scriptblock]::Create($s.Substring($i+$m.Length+4))) } catch { Write-Host ('[ERRORE VALIDATORE] '+$_.Exception.Message); exit 2 }"
set "TEST_RC=%ERRORLEVEL%"
echo.
echo Codice test: %TEST_RC% (0=PASS, 1=motore non conforme, 2=errore validatore)
pause
exit /b %TEST_RC%
:WURA_CACHE_PAYLOAD
# Standalone WURA internal transaction engine. Windows mutation entrypoints require the protected active session.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:IdPattern='[0-9A-F]{48}:[0-9A-F]{16}'
$script:StampPattern='[0-9]{8}_[0-9]{6}_[0-9]{1,5}'
$script:SessionPattern='[0-9]{1,5}(?:_[0-9]{1,5}){3}'
function Assert-Token([string]$Value,[string]$Pattern) {
    if($Value -cnotmatch ('\A(?:'+$Pattern+')\z')){throw 'Invalid transaction token'}
}
function Read-StrictLines([string]$Path) {
    $f=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($f.Length -lt 3 -or $f.Length -gt 8192){throw 'Journal size invalid'}
        $b=[byte[]]::new([int]$f.Length);$offset=0
        while($offset -lt $b.Length){$n=$f.Read($b,$offset,$b.Length-$offset);if($n -le 0){throw 'Journal truncated'};$offset+=$n}
    }finally{$f.Dispose()}
    foreach($c in $b){if($c -ne 13 -and $c -ne 10 -and ($c -lt 32 -or $c -gt 126)){throw 'Journal encoding invalid'}}
    $s=[Text.Encoding]::ASCII.GetString($b)
    if(-not $s.EndsWith("`r`n",[StringComparison]::Ordinal)){throw 'Incomplete journal line'}
    $rows=$s.Substring(0,$s.Length-2).Split([string[]]@("`r`n"),[StringSplitOptions]::None)
    foreach($r in $rows){if($r.Length -eq 0 -or $r.IndexOfAny(@([char]13,[char]10)) -ge 0){throw 'Journal line invalid'}}
    return ,$rows
}
function Parse-CacheRecord([string[]]$Rows,[string]$Session,[string]$Tag,[string]$Stamp) {
    Assert-Token $Session $script:SessionPattern;Assert-Token $Tag 'SD|CR';Assert-Token $Stamp $script:StampPattern
    if($Rows.Count -lt 7 -or $Rows[0] -cne 'WURA_CACHE_V1' -or $Rows[1] -cne ('SESSION='+$Session) -or $Rows[2] -cne ('TAG='+$Tag) -or $Rows[3] -cne ('STAMP='+$Stamp)){throw 'Cache record header mismatch'}
    if($Rows[4] -cnotmatch ('\APARENT=('+ $script:IdPattern +')\z')){throw 'Parent identity invalid'};$parent=$Matches[1]
    if($Rows[5] -cnotmatch ('\AOBJECT=('+ $script:IdPattern +')\z')){throw 'Object identity invalid'};$id=$Matches[1]
    $events=($Rows[6..($Rows.Count-1)] -join '|')
    $status=switch -CaseSensitive ($events){
        'RENAME_INTENT' {'PENDING'}
        'RENAME_INTENT|RENAME_NOT_MOVED' {'NOT_MOVED'}
        'RENAME_INTENT|RENAME_VERIFIED' {'VERIFIED'}
        'RENAME_INTENT|RENAME_VERIFIED|COMPENSATE_INTENT' {'COMPENSATION_PENDING'}
        'RENAME_INTENT|RENAME_VERIFIED|COMPENSATE_INTENT|COMPENSATE_VERIFIED' {'COMPENSATED'}
        default {throw 'Cache record event sequence invalid'}
    }
    [pscustomobject]@{Session=$Session;Tag=$Tag;Stamp=$Stamp;Parent=$parent;Id=$id;Status=$status}
}
function Parse-SwapRecord([string[]]$Rows,[string]$Session,[string]$Tag,[string]$Stamp) {
    Assert-Token $Session $script:SessionPattern;Assert-Token $Tag 'SD|CR';Assert-Token $Stamp $script:StampPattern
    if($Rows.Count -lt 11 -or $Rows[0] -cne 'WURA_ROLLBACK_V1' -or $Rows[1] -cne ('SESSION='+$Session) -or $Rows[2] -cne ('TAG='+$Tag) -or $Rows[3] -cne ('STAMP='+$Stamp)){throw 'Rollback record header mismatch'}
    if($Rows[4] -cnotmatch '\ASOURCE_KIND=(CACHE|PRESERVED)\z'){throw 'Source kind invalid'};$sourceKind=$Matches[1]
    if($Rows[5] -cnotmatch ('\ASOURCE_SESSION=('+ $script:SessionPattern +')\z')){throw 'Source session invalid'};$sourceSession=$Matches[1]
    if($Rows[6] -cnotmatch ('\ASOURCE_STAMP=('+ $script:StampPattern +')\z')){throw 'Source stamp invalid'};$sourceStamp=$Matches[1]
    if($Rows[7] -cnotmatch ('\APARENT=('+ $script:IdPattern +')\z')){throw 'Parent identity invalid'};$parent=$Matches[1]
    if($Rows[8] -cnotmatch ('\ACURRENT=('+ $script:IdPattern +')\z')){throw 'Current identity invalid'};$c=$Matches[1]
    if($Rows[9] -cnotmatch ('\ABACKUP=('+ $script:IdPattern +')\z')){throw 'Backup identity invalid'};$b=$Matches[1]
    if($c -ceq $b){throw 'Identical current and backup IDs'}
    $events=($Rows[10..($Rows.Count-1)] -join '|')
    $seq=@('PLAN','SAVE_INTENT','SAVE_VERIFIED','RESTORE_INTENT','RESTORE_VERIFIED','COMMIT')
    $status=$null
    for($i=1;$i -le $seq.Count;$i++){
        if($events -ceq ($seq[0..($i-1)] -join '|')){$status=if($i -eq $seq.Count){'COMMITTED'}else{'PENDING'};break}
    }
    if($events -ceq 'PLAN|ABORT_NO_MOVE' -or $events -ceq 'PLAN|SAVE_INTENT|ABORT_NO_MOVE'){$status='NOT_MOVED'}
    $comp=@('COMPENSATE_INTENT','COMPENSATE_VERIFIED','ABORT')
    for($i=2;$i -le 4;$i++){
        for($j=1;$j -le $comp.Count;$j++){
            $candidate=@($seq[0..($i-1)])+@($comp[0..($j-1)])
            if($events -ceq ($candidate -join '|')){$status=if($j -eq 3){'COMPENSATED'}else{'COMPENSATION_PENDING'}}
        }
    }
    if($null -eq $status){throw 'Rollback record event sequence invalid'}
    [pscustomobject]@{Session=$Session;Tag=$Tag;Stamp=$Stamp;SourceKind=$sourceKind;SourceSession=$sourceSession;SourceStamp=$sourceStamp;Parent=$parent;CurrentId=$c;BackupId=$b;Status=$status}
}
function Get-SwapState($Native,[string]$C,[string]$B) {
    if([string]::IsNullOrWhiteSpace($C) -or [string]::IsNullOrWhiteSpace($B) -or $C -ceq 'ABSENT' -or $B -ceq 'ABSENT' -or $C -ceq $B){return 'INVALID_PLAN'}
    $ci=$Native.Id('current');$bi=$Native.Id('backup');$si=$Native.Id('preserved')
    if($ci -ceq $C -and $bi -ceq $B -and $si -ceq 'ABSENT'){return 'READY'}
    if($ci -ceq 'ABSENT' -and $bi -ceq $B -and $si -ceq $C){return 'SAVED'}
    if($ci -ceq $B -and $bi -ceq 'ABSENT' -and $si -ceq $C){return 'RESTORED'}
    return 'AMBIGUOUS'
}
# Shared testable logic. The native adapter is path-restricted; all mutations require a fresh guard.
# WriteEvent must append durably and reject partial/unexpected records. No success on uncertain journal.
function Invoke-VerifiedSwap($Native,[string]$C,[string]$B,[scriptblock]$Guard,[scriptblock]$WriteEvent) {
    if((Get-SwapState $Native $C $B) -cne 'READY'){throw 'Swap precondition not satisfied'}
    $phase='PLAN';$journalHealthy=$true
    try {
        & $Guard
        try{& $WriteEvent 'SAVE_INTENT'}catch{$journalHealthy=$false;throw};$phase='SAVE_INTENT'
        & $Guard
        $Native.Move('current','preserved',$C)
        if((Get-SwapState $Native $C $B) -cne 'SAVED'){throw 'First move uncertain'}
        & $Guard
        try{& $WriteEvent 'SAVE_VERIFIED'}catch{$journalHealthy=$false;throw};$phase='SAVE_VERIFIED'
        & $Guard
        try{& $WriteEvent 'RESTORE_INTENT'}catch{$journalHealthy=$false;throw};$phase='RESTORE_INTENT'
        & $Guard
        $Native.Move('backup','current',$B)
        if((Get-SwapState $Native $C $B) -cne 'RESTORED'){throw 'Second move uncertain'}
        & $Guard
        try{& $WriteEvent 'RESTORE_VERIFIED'}catch{$journalHealthy=$false;throw};$phase='RESTORE_VERIFIED'
        try{& $WriteEvent 'COMMIT'}catch{$journalHealthy=$false;throw}
        return 'COMMITTED'
    } catch {
        $cause=$_.Exception.Message
        if(-not $journalHealthy){throw ('Journal write uncertain: '+$cause)}
        $state=Get-SwapState $Native $C $B
        if($state -ceq 'READY' -and $phase -in @('PLAN','SAVE_INTENT')){
            & $WriteEvent 'ABORT_NO_MOVE';return 'ABORT_NO_MOVE'
        }
        if($state -ceq 'SAVED' -and $phase -in @('SAVE_INTENT','SAVE_VERIFIED','RESTORE_INTENT')){
            # Compensate only after a fresh guard. If the guard has failed, preserve the journal and block.
            & $Guard
            & $WriteEvent 'COMPENSATE_INTENT'
            & $Guard
            $Native.Move('preserved','current',$C)
            if((Get-SwapState $Native $C $B) -cne 'READY'){throw 'Compensation uncertain'}
            & $Guard
            & $WriteEvent 'COMPENSATE_VERIFIED';& $WriteEvent 'ABORT'
            return 'COMPENSATED'
        }
        throw ('Swap requires recovery review: '+$cause)
    }
}
function Assert-ProtectedPath([string]$Path,[bool]$Directory) {
    $a=[IO.File]::GetAttributes($Path)
    if(($a -band [IO.FileAttributes]::ReparsePoint) -or ([bool]($a -band [IO.FileAttributes]::Directory) -ne $Directory)){throw 'Unsafe protected path'}
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-32-544','S-1-5-18')
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Untrusted record owner'}
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if($rules.Count -eq 0){throw 'Empty record ACL'}
    foreach($r in $rules){if($r.AccessControlType -ne 'Allow' -or $r.IdentityReference.Value -notin $trusted){throw 'Untrusted record ACL'}}
    foreach($sid in $trusted){if(-not @($rules|Where-Object{$_.IdentityReference.Value -eq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)}).Count){throw 'Required record ACL missing'}}
}
function Get-SessionBackups([string]$Session) {
    Assert-Token $Session $script:SessionPattern
    Assert-ProtectedPath $script:SecureRoot $true
    $d=Join-Path $script:SecureRoot ('Session_'+$Session);Assert-ProtectedPath $d $true
    $d=Join-Path $d 'Backups';Assert-ProtectedPath $d $true
    return $d
}
function Get-CacheRecordPath([string]$Session,[string]$Tag,[string]$Stamp) {
    Assert-Token $Tag 'SD|CR';Assert-Token $Stamp $script:StampPattern
    Join-Path (Get-SessionBackups $Session) ('Cache_'+$Tag+'_'+$Stamp+'.txt')
}
function Set-ProtectedRecordOwner([string]$Path) {
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}
function New-ProtectedRecord([string]$Path,[string[]]$Rows) {
    Assert-ProtectedPath ([IO.Path]::GetDirectoryName($Path)) $true
    $text=($Rows -join "`r`n")+"`r`n"
    if($text -match '[^\x20-\x7e\r\n]'){throw 'Record encoding'}
    $bytes=[Text.Encoding]::ASCII.GetBytes($text)
    $f=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
    Set-ProtectedRecordOwner $Path
    Assert-ProtectedPath $Path $false
    if(((Read-StrictLines $Path) -join "`n") -cne ($Rows -join "`n")){throw 'Initial record verification failed'}
}
function Add-ProtectedEvent([string]$Path,[string]$Event,[string[]]$Expected) {
    Assert-Token $Event '[A-Z_]+'
    Assert-ProtectedPath $Path $false
    $before=Read-StrictLines $Path
    if(($before -join "`n") -cne ($Expected -join "`n")){throw 'Journal changed'}
    $b=[Text.Encoding]::ASCII.GetBytes($Event+"`r`n")
    $f=[IO.File]::Open($Path,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
    $after=Read-StrictLines $Path
    if(($after -join "`n") -cne ((@($Expected)+$Event) -join "`n")){throw 'Journal append verification failed'}
}
function Read-CacheRecord([string]$Session,[string]$Tag,[string]$Stamp) {
    $p=Get-CacheRecordPath $Session $Tag $Stamp;Assert-ProtectedPath $p $false
    Parse-CacheRecord (Read-StrictLines $p) $Session $Tag $Stamp
}
function Get-TrustedCacheWindowsRoot {
    # Match the native cache adapter's Windows root check. Linux fixtures mock this function.
    $win=[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    if(-not $win -or -not $env:SystemRoot){return ''}
    $win=[IO.Path]::GetFullPath($win)
    if(-not [string]::Equals($win,[IO.Path]::GetFullPath($env:SystemRoot),[StringComparison]::OrdinalIgnoreCase)){throw 'Windows root mismatch'}
    return $win
}
function Assert-CacheRootAcl([string]$Path) {
    # Refuse unexpected root ownership or any effective untrusted write/delete/ACL right.
    # This proves root identity/provenance, not the integrity of every cached payload.
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Cache root owner untrusted'}
    # write data/add file, append/create directory, write EA, delete child, write attributes, delete, WRITE_DAC, WRITE_OWNER
    $unsafe=0x500D0156
    # CryptSvc is trusted for ACEs on the fixed catroot2 directory and its WURA backups only.
    # Never extend the owner allowlist; never grant permissions or alter ACLs.
    $aceTrusted=@($trusted)
    $winRoot=Get-TrustedCacheWindowsRoot
    if($winRoot){
        $crPattern='\A'+[regex]::Escape($winRoot.TrimEnd([char]92)+'\System32\catroot2')+'(?:\.WURA_(?:SAVED_)?[0-9]{8}_[0-9]{6}_[0-9]{1,5})?\z'
        if($Path -match $crPattern){$aceTrusted+='S-1-5-80-242729624-280608522-2219052887-3187409060-2225943459'}
    }
    foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $aceTrusted -and -not ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ([int64]$r.FileSystemRights -band $unsafe)){throw ('Cache root has untrusted mutation rights: Path='+$Path+' SID='+$r.IdentityReference.Value+' Rights='+$r.FileSystemRights)}
    }
}
function Read-VerifiedSource([string]$Kind,[string]$Session,[string]$Tag,[string]$Stamp) {
    Assert-Token $Kind 'CACHE|PRESERVED';Assert-Token $Session $script:SessionPattern;Assert-Token $Tag 'SD|CR';Assert-Token $Stamp $script:StampPattern
    if($Kind -ceq 'CACHE'){
        $r=Read-CacheRecord $Session $Tag $Stamp
        if($r.Status -cne 'VERIFIED'){throw 'Cache provenance not terminal verified'}
        return [pscustomobject]@{Kind=$Kind;Session=$Session;Tag=$Tag;Stamp=$Stamp;Parent=$r.Parent;Id=$r.Id}
    }
    $p=Join-Path (Get-SessionBackups $Session) ('Rollback_'+$Tag+'_'+$Stamp+'.txt');Assert-ProtectedPath $p $false
    $r=Parse-SwapRecord (Read-StrictLines $p) $Session $Tag $Stamp
    if($r.Status -cne 'COMMITTED'){throw 'Preserved cache provenance not committed'}
    return [pscustomobject]@{Kind=$Kind;Session=$Session;Tag=$Tag;Stamp=$Stamp;Parent=$r.Parent;Id=$r.CurrentId}
}
function Get-VerifiedCandidates([string]$Tag) {
    Assert-Token $Tag 'SD|CR'
    foreach($d in @(Get-ChildItem -LiteralPath $script:SecureRoot -Directory -Force -ErrorAction Stop)){
        if($d.Name -cnotmatch ('\ASession_('+$script:SessionPattern+')\z')){continue};$session=$Matches[1]
        try{
            $bp=Get-SessionBackups $session
            foreach($f in @(Get-ChildItem -LiteralPath $bp -File -Force -ErrorAction Stop)){
                if($f.Name -cnotmatch ('\A(Cache|Rollback)_'+$Tag+'_('+$script:StampPattern+')\.txt\z')){continue};$kind=if($Matches[1] -ceq 'Cache'){'CACHE'}else{'PRESERVED'};$stamp=$Matches[2]
                $n=$null
                try{
                    $r=Read-VerifiedSource $kind $session $Tag $stamp
                    $n=[WuraCacheIdentity]::new($Tag,$stamp,$stamp,($kind -ceq 'PRESERVED'))
                    if($n.RootIdentity -cne $r.Parent -or $n.Id('backup') -cne $r.Id){continue}
                    Assert-CacheRootAcl ($n.PathFor('backup'))
                    if($n.Id('backup') -cne $r.Id){continue}
                    $r
                }catch{Write-Host ('[BACKUP] Record excluded: '+$f.Name+' | '+$_.Exception.Message)}finally{if($null -ne $n){$n.Dispose()}}
            }
        }catch{Write-Host ('[BACKUP] Session excluded: '+$d.Name+' | '+$_.Exception.Message)}
    }
}
function Get-UniqueCandidates([string]$Tag) {
    $rows=@(Get-VerifiedCandidates $Tag)
    foreach($g in @($rows|Group-Object -Property Kind,Stamp)){
        if($g.Count -eq 1){$g.Group[0]}else{Write-Host ('[BACKUP] Duplicated provenance excluded: '+$g.Name)}
    }
}
function Initialize-RootContext {
    if($env:OS -cne 'Windows_NT'){throw 'Windows only'}
    $me=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if(-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevation required'}
    $script:SecureRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WindowsUpdateRepairAssistant.Secure'
    if($script:SecureRoot -ine $env:WURA_SECURE_ROOT){throw 'Secure root mismatch'}
    $a=[IO.DirectoryInfo]::new($script:SecureRoot)
    while($null -ne $a){$attr=[IO.File]::GetAttributes($a.FullName);if(($attr -band [IO.FileAttributes]::ReparsePoint) -or -not ($attr -band [IO.FileAttributes]::Directory)){throw 'Unsafe secure root ancestor'};$a=$a.Parent}
    Assert-ProtectedPath $script:SecureRoot $true
}
function Initialize-ProductionContext {
    Initialize-RootContext
    Assert-Token $env:WURA_SESSION_ID $script:SessionPattern
    $script:Session=$env:WURA_SESSION_ID
    $script:Backups=Get-SessionBackups $script:Session
    $script:Work=Join-Path (Join-Path $script:SecureRoot ('Session_'+$script:Session)) 'Work';Assert-ProtectedPath $script:Work $true
    $lock=Join-Path $script:SecureRoot 'Active.session';Assert-ProtectedPath $lock $false
    if([IO.File]::ReadAllText($lock,[Text.Encoding]::ASCII) -cne $script:Session){throw 'Active session mismatch'}
}
function Show-RecoveryRecords {
    Initialize-RootContext
    $lock=Join-Path $script:SecureRoot 'Active.session';Assert-ProtectedPath $lock $false
    $session=[IO.File]::ReadAllText($lock,[Text.Encoding]::ASCII);Assert-Token $session $script:SessionPattern
    Write-Host ('[RECOVERY REPORT] Session='+$session+' | sola lettura; nessuna autorizzazione al ripristino')
    $p=Get-SessionBackups $session
    $total=0;$pending=0
    foreach($f in @(Get-ChildItem -LiteralPath $p -File -Force -ErrorAction Stop)){
        if($f.Name -cnotmatch ('\A(Cache|Rollback)_(SD|CR)_('+$script:StampPattern+')\.txt\z')){continue}
        $kind=$Matches[1];$tag=$Matches[2];$stamp=$Matches[3];$total++
        try{
            Assert-ProtectedPath $f.FullName $false
            $rows=Read-StrictLines $f.FullName
            $r=if($kind -ceq 'Cache'){Parse-CacheRecord $rows $session $tag $stamp}else{Parse-SwapRecord $rows $session $tag $stamp}
            if($r.Status -in @('PENDING','COMPENSATION_PENDING')){$pending++}
            Write-Host ($f.Name+' | journal='+$r.Status+' | stato filesystem e servizi NON verificato')
        }catch{$pending++;Write-Host ($f.Name+' | INVALID_OR_UNREADABLE | '+$_.Exception.Message)}
    }
    Write-Host ('[RECOVERY REPORT] Records='+$total+' ReviewRequired='+$pending)
    Write-Host 'Non eliminare Active.session. Conservare log, backup e journal. Revisione manuale necessaria.'
}
function Invoke-ProtectedSelfTest {
    # Real elevated ACL and durable record smoke test. Never constructs a cache adapter or touches Windows caches.
    $name='ProtectedFixture_'+[Guid]::NewGuid().ToString('N')
    $p=Join-Path $script:Work $name
    if(Test-Path -LiteralPath $p){throw 'Protected fixture collision'}
    [void][IO.Directory]::CreateDirectory($p)
    Set-ProtectedRecordOwner $p
    Assert-ProtectedPath $p $true
    Write-Host 'PASS PROTECTED_DIRECTORY_ACL'
    $r=Join-Path $p 'record.txt'
    New-ProtectedRecord $r @('PLAN')
    Assert-ProtectedPath $r $false
    Write-Host 'PASS PROTECTED_RECORD_ACL'
    Add-ProtectedEvent $r 'INTENT' @('PLAN')
    if(((Read-StrictLines $r)-join '|') -cne 'PLAN|INTENT'){throw 'Protected record append mismatch'}
    Write-Host 'PASS PROTECTED_DURABLE_APPEND'
    $refused=$false;try{New-ProtectedRecord $r @('REPLACE')}catch{$refused=$true}
    if(-not $refused -or ((Read-StrictLines $r)-join '|') -cne 'PLAN|INTENT'){throw 'Existing record overwritten'}
    Write-Host 'PASS PROTECTED_NO_OVERWRITE'
    $refused=$false;try{Add-ProtectedEvent $r 'WRONG' @('PLAN')}catch{$refused=$true}
    if(-not $refused -or ((Read-StrictLines $r)-join '|') -cne 'PLAN|INTENT'){throw 'Incorrect journal prefix accepted'}
    Write-Host 'PASS PROTECTED_PREFIX_REJECT'
    $refused=$false;try{Assert-ProtectedPath $r $true}catch{$refused=$true}
    if(-not $refused){throw 'Wrong object kind accepted'}
    Write-Host 'PASS PROTECTED_WRONG_KIND_REJECT'
    Assert-CacheRootAcl $p
    Write-Host 'PASS PROTECTED_CACHE_ROOT_ACL'
    Write-Host 'PROTECTED_TEST_TOTAL=7 PASS=7 FAIL=0'
    return 0
}
function Invoke-ProductionAction([string]$Action,[string]$Tag,[string]$Stamp) {
    Initialize-ProductionContext
    if($Action -eq 'LIST'){
        Assert-Token $Tag 'SD|CR|ALL'
        $tags=if($Tag -ceq 'ALL'){@('SD','CR')}else{@($Tag)}
        $c=@(foreach($listTag in $tags){Get-UniqueCandidates $listTag})
        foreach($r in $c){Write-Host ('VERIFIED_IDENTITY | '+$r.Tag+' | '+$r.Kind+' | '+$r.Stamp+' | Session='+$r.Session)}
        Write-Host ('Backup con identita verificata: '+$c.Count);return 0
    }
    Assert-Token $Tag 'SD|CR'
    if($Action -eq 'SELECT'){
        Assert-Token $Stamp $script:StampPattern
        $c=@(Get-UniqueCandidates $Tag)
        if(-not $c.Count){Write-Host 'Nessun backup verificato. I backup storici non sono autorizzati.';return 1}
        for($i=0;$i -lt $c.Count;$i++){Write-Host ('['+($i+1)+'] '+$c[$i].Tag+' '+$c[$i].Kind+' '+$c[$i].Stamp+' | Session='+$c[$i].Session)}
        $text=Read-Host 'Numero backup da ripristinare (0 annulla)';[int]$index=0
        if(-not [int]::TryParse($text,[ref]$index) -or $index -lt 1 -or $index -gt $c.Count){return 1}
        $r=$c[$index-1]
        $sel=Join-Path $script:Work ('RollbackSelection_'+$Stamp+'.txt')
        New-ProtectedRecord $sel @('WURA_SELECTION_V1',$r.Kind,$r.Session,$r.Tag,$r.Stamp,$r.Parent,$r.Id)
        Write-Host 'La cache corrente sara conservata; il backup non certifica il contenuto. Nessuna sovrascrittura.'
        return 0
    }
    Assert-Token $Stamp $script:StampPattern
    if($Action -eq 'RENAME' -and $Tag -eq 'CR' -and $env:CACHE_ADVANCED -cne 'YES'){throw 'Conservative policy forbids catroot2'}
    $scope=if($Tag -eq 'CR' -or $Action -eq 'COMPENSATE' -or $env:CACHE_ADVANCED -eq 'YES'){'ADV'}else{'CONS'}
    if($Action -in @('RENAME','COMPENSATE','SWAP') -and $Tag -eq 'CR' -and $scope -ne 'ADV'){throw 'CryptSvc scope required'}
    $guard={Assert-ProductionGate $scope}
    $n=$null
    try {
        if($Action -eq 'RENAME'){
            $p=Get-CacheRecordPath $script:Session $Tag $Stamp
            $n=[WuraCacheIdentity]::new($Tag,$Stamp,$Stamp)
            & $guard
            $id=$n.Id('current')
            if($id -ceq 'ABSENT' -or $n.Id('backup') -cne 'ABSENT'){throw 'Rename precondition failed'}
            Assert-CacheRootAcl ($n.PathFor('current'))
            if($n.Id('current') -cne $id){throw 'Cache identity changed'}
            $rows=@('WURA_CACHE_V1',('SESSION='+$script:Session),('TAG='+$Tag),('STAMP='+$Stamp),('PARENT='+$n.RootIdentity),('OBJECT='+$id),'RENAME_INTENT')
            New-ProtectedRecord $p $rows
            $script:TransactionStarted=$true
            try{& $guard;$n.Move('current','backup',$id)}catch{
                if($n.Id('current') -ceq $id -and $n.Id('backup') -ceq 'ABSENT'){
                    Add-ProtectedEvent $p 'RENAME_NOT_MOVED' $rows;Write-Host ('[CACHE] Not moved: '+$_.Exception.Message);return 1
                };throw
            }
            if($n.Id('current') -cne 'ABSENT' -or $n.Id('backup') -cne $id){throw 'Rename identity postcondition uncertain'}
            & $guard
            Add-ProtectedEvent $p 'RENAME_VERIFIED' $rows
            Write-Host ('[CACHE] Verified identity '+$Tag+' '+$Stamp);return 0
        }
        if($Action -eq 'COMPENSATE'){
            $p=Get-CacheRecordPath $script:Session $Tag $Stamp;$r=Read-CacheRecord $script:Session $Tag $Stamp
            $n=[WuraCacheIdentity]::new($Tag,$Stamp,$Stamp)
            if($r.Status -cne 'VERIFIED' -or $n.RootIdentity -cne $r.Parent -or $n.Id('backup') -cne $r.Id -or $n.Id('current') -cne 'ABSENT'){throw 'Compensation precondition failed'}
            Assert-CacheRootAcl ($n.PathFor('backup'));$rows=Read-StrictLines $p
            & $guard;$script:TransactionStarted=$true;Add-ProtectedEvent $p 'COMPENSATE_INTENT' $rows
            & $guard;$n.Move('backup','current',$r.Id)
            if($n.Id('current') -cne $r.Id -or $n.Id('backup') -cne 'ABSENT'){throw 'Compensation uncertain'}
            & $guard
            Add-ProtectedEvent $p 'COMPENSATE_VERIFIED' (@($rows)+'COMPENSATE_INTENT');return 0
        }
        if($Action -eq 'SWAP'){
            $sel=Join-Path $script:Work ('RollbackSelection_'+$Stamp+'.txt');Assert-ProtectedPath $sel $false
            $s=Read-StrictLines $sel
            if($s.Count -ne 7 -or $s[0] -cne 'WURA_SELECTION_V1' -or $s[3] -cne $Tag){throw 'Invalid selection'}
            $r=Read-VerifiedSource $s[1] $s[2] $s[3] $s[4]
            if($r.Parent -cne $s[5] -or $r.Id -cne $s[6]){throw 'Selection no longer valid'}
            if($r.Kind -ceq 'PRESERVED' -and $r.Stamp -ceq $Stamp){throw 'Preserved destination collision'}
            $n=[WuraCacheIdentity]::new($Tag,$r.Stamp,$Stamp,($r.Kind -ceq 'PRESERVED'))
            if($n.RootIdentity -cne $r.Parent -or $n.Id('backup') -cne $r.Id){throw 'Backup identity mismatch'}
            $c=$n.Id('current');$b=$r.Id
            if((Get-SwapState $n $c $b) -cne 'READY'){throw 'Swap precondition failed'}
            Assert-CacheRootAcl ($n.PathFor('current'));Assert-CacheRootAcl ($n.PathFor('backup'))
            & $guard
            $p=Join-Path $script:Backups ('Rollback_'+$Tag+'_'+$Stamp+'.txt')
            $script:SwapRows=@('WURA_ROLLBACK_V1',('SESSION='+$script:Session),('TAG='+$Tag),('STAMP='+$Stamp),('SOURCE_KIND='+$r.Kind),('SOURCE_SESSION='+$r.Session),('SOURCE_STAMP='+$r.Stamp),('PARENT='+$r.Parent),('CURRENT='+$c),('BACKUP='+$b),'PLAN')
            New-ProtectedRecord $p $script:SwapRows
            $script:TransactionStarted=$true
            $write={param($event) [void](Parse-SwapRecord (@($script:SwapRows)+$event) $script:Session $Tag $Stamp);Add-ProtectedEvent $p $event $script:SwapRows;$script:SwapRows+= $event}
            $result=Invoke-VerifiedSwap $n $c $b $guard $write
            Write-Host ('[ROLLBACK] Result='+$result)
            if($result -ceq 'COMMITTED'){return 0};return 1
        }
        throw 'Unknown cache action'
    }finally{if($null -ne $n){$n.Dispose()}}
}

function Assert-ProductionGate([string]$Scope,[bool]$PreflightOnly=$false) {
    $env:WURA_STOP_SET=$Scope
    function TestCacheWindow([long]$u0,[long]$q0,[long]$f0,[long]$u1,[long]$q1,[long]$f1){if($u0 -le 0 -or $q0 -lt 0 -or $f0 -le 0 -or $f1 -ne $f0){return 'INVALID_CLOCK'};$wall=($u1-$u0)/10000000.0;$mono=($q1-$q0)/[double]$f0;if($wall -lt 0 -or $mono -lt 0){return 'CLOCK_REVERSED'};if($wall -ge 300 -or $mono -ge 300){return 'WINDOW_EXPIRED'};if([Math]::Abs($wall-$mono) -gt 15){return 'CLOCK_DIVERGENCE'};return 'FRESH'};function PendingRegistry{$cbs='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing';foreach($p in @(($cbs+'\RebootPending'),($cbs+'\RebootInProgress'),($cbs+'\PackagesPending'),'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){if(Test-Path -LiteralPath $p -ErrorAction Stop){return 'PENDING_SERVICING'}};$pk='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\Pending';if(Test-Path -LiteralPath $pk -ErrorAction Stop){if(@(Get-ChildItem -LiteralPath $pk -ErrorAction Stop).Count -gt 0){return 'PENDING_WU_SERVICES'}};$k=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop;try{foreach($n in @('PendingFileRenameOperations','PendingFileRenameOperations2')){if($k.GetValueNames() -contains $n){if($k.GetValueKind($n) -ne [Microsoft.Win32.RegistryValueKind]::MultiString){return 'PFRO_INVALID'};$v=$k.GetValue($n);if($null -eq $v){return 'PFRO_INVALID'};if(@($v | Where-Object{([string]$_).Length -gt 0}).Count -gt 0){return 'PFRO_PENDING'}}}}finally{$k.Dispose()};return 'CLEAR'};if($env:WURA_CACHE_CLOCK -notmatch '^([0-9]{1,20}):([0-9]{1,20}):([0-9]{1,20})$'){throw 'Clock anchor missing or invalid'};$u0=[long]$Matches[1];$q0=[long]$Matches[2];$f0=[long]$Matches[3];function Fresh{TestCacheWindow $u0 $q0 $f0 ([DateTime]::UtcNow.Ticks) ([Diagnostics.Stopwatch]::GetTimestamp()) ([Diagnostics.Stopwatch]::Frequency)};$t=Fresh;if($t -ne 'FRESH'){throw $t};$rboot=PendingRegistry;if($rboot -ne 'CLEAR'){throw $rboot};$names=@('bits','wuauserv');if($env:WURA_STOP_SET -eq 'ADV'){$names+='cryptsvc'}elseif($env:WURA_STOP_SET -ne 'CONS'){throw 'Invalid scope'};if($PreflightOnly){if(-not $script:SingleProcessActive -or $Scope -cne 'ADV'){throw 'Invalid preflight scope'};$t=Fresh;if($t -ne 'FRESH'){throw $t};return};if($script:SingleProcessActive){foreach($n in $names){if((Get-SingleService $n).State -ne 1){throw ('Required service not stopped: '+$n)}}}else{$rows=@(Get-CimInstance Win32_Service -Filter ('Name='+[char]39+'bits'+[char]39+' OR Name='+[char]39+'wuauserv'+[char]39+' OR Name='+[char]39+'cryptsvc'+[char]39) -OperationTimeoutSec 5 -ErrorAction Stop);foreach($n in $names){$r=@($rows|Where-Object{$_.Name -eq $n});if($r.Count -ne 1 -or $r[0].State -ne 'Stopped'){throw ('Required service not stopped: '+$n)}}};$t=Fresh;if($t -ne 'FRESH'){throw $t};Write-Host '[SERVICE GATE] Required services stopped, registry clear, clock fresh'
}

# No child process inside this module. All external observations are fail-closed.
function Get-SingleService([string]$Name) { [WuraScm]::Query($Name) }
function Send-SingleStop([string]$Name) { [WuraScm]::Stop($Name) }
function Send-SingleStart([string]$Name) { [WuraScm]::Start($Name) }
function Wait-SingleService([string]$Name,[int]$Target) {
    if($Name -cnotin @('bits','wuauserv','cryptsvc') -or $Target -notin @(1,4)){throw 'Invalid wait target'}
    $timer=[Diagnostics.Stopwatch]::StartNew();$last='';$lastState=0;$lastCP=-1;$progress=0;$stableFrom=-1
    while($timer.ElapsedMilliseconds -lt 90000){
        $s=Get-SingleService $Name;$ms=$timer.ElapsedMilliseconds
        $key=('{0}/{1}/{2}/{3}' -f $s.State,$s.Pid,$s.CheckPoint,$s.WaitHint)
        if($key -cne $last){Write-Host ('[SCM WAIT] '+$Name+' Target='+$Target+' State='+$s.State+' PID='+$s.Pid+' CP='+$s.CheckPoint+' WH='+$s.WaitHint+' ElapsedMs='+$ms);$last=$key}
        if($ms -ge 90000){break}
        if($s.State -eq $Target){
            if($stableFrom -lt 0){$stableFrom=$ms}
            if($ms-$stableFrom -ge 500){return}
        }elseif($stableFrom -ge 0){throw ('SCM TARGET_LOST '+$Name)}
        if($s.State -ne $lastState -or $s.CheckPoint -gt $lastCP){$progress=$ms;$lastState=$s.State;$lastCP=$s.CheckPoint}
        $pending=$s.State -in @(2,3,5,6)
        $limit=if($pending){[Math]::Min(60000,[Math]::Max(10000,[long]$s.WaitHint))}else{5000}
        if($s.State -ne $Target -and $ms-$progress -ge $limit){throw ('SCM NO_PROGRESS '+$Name+' state='+$s.State)}
        Start-Sleep -Milliseconds 250
    }
    throw ('SCM TIMEOUT '+$Name)
}
function Write-SingleJournal([string]$Target,[string]$Event,$Original) {
    Assert-Token $Target 'SESSION|bits|wuauserv|cryptsvc|SD|CR'
    Assert-Token $Event 'STOP_INTENT|STOP_VERIFIED|RESTORE_INTENT|RESTORE_VERIFIED|SERVICES_VERIFIED|RENAME_INTENT|RENAME_VERIFIED|RENAME_NOT_MOVED|ROLLBACK_INTENT|ROLLBACK_VERIFIED'
    $path=Join-Path (Join-Path (Join-Path $script:SecureRoot ('Session_'+$script:Session)) 'Logs') 'MutationJournal.txt'
    if($path -ine $env:MUTATION_JOURNAL){throw 'Mutation journal path mismatch'}
    Assert-ProtectedPath ([IO.Path]::GetDirectoryName($path)) $true
    $a=[IO.File]::GetAttributes($path);if($a -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)){throw 'Unsafe mutation journal'}
    $line=[DateTime]::UtcNow.ToString('o')+' '+$Target+' '+$Event+' Stamp='+$env:RESETSTAMP
    foreach($pair in @(@('InitialBITS','bits'),@('InitialWU','wuauserv'),@('InitialCrypt','cryptsvc'))){$line+=' '+$pair[0]+'='+$(if($Original[$pair[1]] -eq 4){'YES'}else{'NO'})}
    $line+=' CacheBITS=UNKNOWN CacheWU=UNKNOWN'+"`r`n"
    $b=[Text.Encoding]::ASCII.GetBytes($line)
    # Open, never create a new journal if the session record vanished.
    $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{[void]$f.Seek(0,[IO.SeekOrigin]::End);$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function Invoke-SingleCacheAction([string]$Action,[string]$Tag,[string]$Stamp){
    $script:TransactionStarted=$false
    try{return [int](Invoke-ProductionAction $Action $Tag $Stamp)}catch{
        Write-Host ('[SINGLE CACHE] '+$_.Exception.Message);return 2
    }
}
function Assert-SingleCachePlan([string]$Mode,[string]$Stamp){
    Assert-Token $Stamp $script:StampPattern
    $tags=if($Mode -ceq 'ADV_RESET'){@('SD','CR')}else{@('CR')}
    foreach($tag in $tags){
        $n=[WuraCacheIdentity]::new($tag,$Stamp,$Stamp)
        try{
            if($n.Id('current') -ceq 'ABSENT' -or $n.Id('backup') -cne 'ABSENT' -or $n.Id('preserved') -cne 'ABSENT'){throw ('Missing current or occupied destination: '+$tag)}
            Assert-CacheRootAcl ($n.PathFor('current'))
        }finally{$n.Dispose()}
    }
    if($Mode -ceq 'CR_ROLLBACK'){
        $sel=Join-Path $script:Work ('RollbackSelection_'+$Stamp+'.txt');Assert-ProtectedPath $sel $false
        $s=Read-StrictLines $sel
        if($s.Count -ne 7 -or $s[0] -cne 'WURA_SELECTION_V1' -or $s[3] -cne 'CR'){throw 'Invalid selection'}
        $r=Read-VerifiedSource $s[1] $s[2] $s[3] $s[4]
        if($r.Parent -cne $s[5] -or $r.Id -cne $s[6]){throw 'Selection changed'}
        $n=[WuraCacheIdentity]::new('CR',$r.Stamp,$Stamp,($r.Kind -ceq 'PRESERVED'))
        try{if($n.RootIdentity -cne $r.Parent -or $n.Id('backup') -cne $r.Id -or (Get-SwapState $n ($n.Id('current')) $r.Id) -cne 'READY'){throw 'Rollback preflight mismatch'};Assert-CacheRootAcl ($n.PathFor('backup'))}finally{$n.Dispose()}
    }
}
function Observe-SingleStopped([int]$Milliseconds=20000){
    if($Milliseconds -lt 500 -or $Milliseconds -gt 20000){throw 'Invalid probe duration'}
    $timer=[Diagnostics.Stopwatch]::StartNew();$samples=0
    while($timer.ElapsedMilliseconds -lt $Milliseconds){
        Assert-ProductionGate 'ADV' 6>$null
        $samples++
        Start-Sleep -Milliseconds 250
    }
    Assert-ProductionGate 'ADV'
    Write-Host ('[SCM PROBE] All stopped throughout sampled interval; Samples='+($samples+1)+' HostPID='+$PID)
}
# Return 0=completed, 10=blocked or verified no net cache mutation, 20=uncertain.
# Other exits are NOT safe results and must retain the session lock.
function Invoke-SingleCritical([string]$Mode,[string]$Stamp){
    Assert-Token $Mode 'ADV_RESET|CR_ROLLBACK|SCM_PROBE'
    Assert-Token $Stamp $script:StampPattern
    if($env:RESETSTAMP -cne $Stamp){throw 'Session stamp mismatch'}
    $script:SingleProcessActive=$true;$env:CACHE_ADVANCED='YES'
    $original=@{};$stopIntents=@{};$captureComplete=$false;$journalHealthy=$true;$restoreOK=$true;$result=10
    try{
        Assert-ProductionGate 'ADV' $true
        if($Mode -cne 'SCM_PROBE'){Assert-SingleCachePlan $Mode $Stamp}
        foreach($name in @('bits','wuauserv','cryptsvc')){
            $s=Get-SingleService $name
            if($s.State -notin @(1,4)){throw ('Initial state transitional: '+$name)}
            $original[$name]=[int]$s.State
        }
        $captureComplete=$true
        Write-Host ('[SCM INITIAL] bits='+$original.bits+' wuauserv='+$original.wuauserv+' cryptsvc='+$original.cryptsvc+' HostPID='+$PID)
        foreach($name in @('bits','wuauserv','cryptsvc')){
            Assert-ProductionGate 'ADV' $true
            $s=Get-SingleService $name
            if($s.State -ne $original[$name]){throw ('Initial service state changed: '+$name)}
            if($s.State -eq 4){
                if(($s.Accepted -band 1) -eq 0){throw ('Service does not accept STOP: '+$name)}
                try{Write-SingleJournal $name STOP_INTENT $original}catch{$journalHealthy=$false;throw}
                $stopIntents[$name]=$true
                Send-SingleStop $name
                Wait-SingleService $name 1
                try{Write-SingleJournal $name STOP_VERIFIED $original}catch{$journalHealthy=$false;throw}
            }else{Wait-SingleService $name 1}
        }
        Assert-ProductionGate 'ADV'
        if($Mode -ceq 'SCM_PROBE'){
            Observe-SingleStopped
            $result=0
        }elseif($Mode -ceq 'CR_ROLLBACK'){
            $result=20
            $rc=Invoke-SingleCacheAction SWAP CR $Stamp
            if($rc -eq 0){$result=0}elseif($rc -eq 1){$result=10}
        }else{
            $result=20
            try{Write-SingleJournal SD RENAME_INTENT $original}catch{$journalHealthy=$false;throw}
            $sd=Invoke-SingleCacheAction RENAME SD $Stamp
            if($sd -eq 1){Write-SingleJournal SD RENAME_NOT_MOVED $original;$result=10}
            elseif($sd -eq 0){
                Write-SingleJournal SD RENAME_VERIFIED $original
                Write-SingleJournal CR RENAME_INTENT $original
                $cr=Invoke-SingleCacheAction RENAME CR $Stamp
                if($cr -eq 0){Write-SingleJournal CR RENAME_VERIFIED $original;$result=0}
                elseif($cr -eq 1){
                    Write-SingleJournal CR RENAME_NOT_MOVED $original
                    Assert-ProductionGate 'ADV'
                    Write-SingleJournal SD ROLLBACK_INTENT $original
                    if((Invoke-SingleCacheAction COMPENSATE SD $Stamp) -eq 0){Write-SingleJournal SD ROLLBACK_VERIFIED $original;$result=10}
                }
            }
        }
    }catch{Write-Host ('[SINGLE CRITICAL] '+$_.Exception.Message)}
    finally{
        if($captureComplete){
            foreach($name in @('cryptsvc','bits','wuauserv')){
                try{
                    $s=Get-SingleService $name
                    if($original[$name] -eq 4 -and $stopIntents.ContainsKey($name)){
                        if($s.State -eq 3){Wait-SingleService $name 1;$s=Get-SingleService $name}
                        if($s.State -eq 1){
                            # Recovery takes precedence over a journal append failure.
                            try{Write-SingleJournal $name RESTORE_INTENT $original}catch{$journalHealthy=$false;Write-Host ('[SCM RESTORE JOURNAL] '+$_.Exception.Message)}
                            Send-SingleStart $name;Wait-SingleService $name 4
                            try{Write-SingleJournal $name RESTORE_VERIFIED $original}catch{$journalHealthy=$false;Write-Host ('[SCM RESTORE JOURNAL] '+$_.Exception.Message)}
                        }else{Wait-SingleService $name 4}
                    }elseif($s.State -ne $original[$name]){throw 'Untouched service state changed; no new control sent'}else{Wait-SingleService $name $original[$name]}
                }catch{$restoreOK=$false;Write-Host ('[SCM RESTORE] '+$name+' '+$_.Exception.Message)}
            }
            foreach($name in @('cryptsvc','bits','wuauserv')){try{if((Get-SingleService $name).State -ne $original[$name]){throw 'State mismatch'}}catch{$restoreOK=$false;Write-Host ('[SCM FINAL] '+$name+' '+$_.Exception.Message)}}
            if($restoreOK){try{Write-SingleJournal SESSION SERVICES_VERIFIED $original}catch{$journalHealthy=$false;Write-Host ('[SCM FINAL JOURNAL] '+$_.Exception.Message)}}
        }
        $script:SingleProcessActive=$false
    }
    if(-not $restoreOK -or -not $journalHealthy){$result=20}
    Write-Host ('[SINGLE RESULT] RC='+$result+' RestoreVerified='+$restoreOK+' JournalHealthy='+$journalHealthy+' HostPID='+$PID)
    return $result
}

$script:ScmSource=@'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Only the three fixed services. No ChangeServiceConfig, no process termination.
public static class WuraScm {
    [StructLayout(LayoutKind.Sequential)]
    public struct Status {
        public uint Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint, Pid, Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicStatus {
        public uint Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint;
    }
    private sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid {
        private Handle() : base(true) {}
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern Handle OpenSCManagerW(string machine, string database, uint access);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern Handle OpenServiceW(Handle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool QueryServiceStatusEx(Handle service, int level, out Status status, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError=true, ExactSpelling=true)]
    private static extern bool ControlService(Handle service, uint control, out BasicStatus status);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern bool StartServiceW(Handle service, uint argc, IntPtr argv);
    private static Handle Manager() {
        Handle h=OpenSCManagerW(null,null,1); int err=Marshal.GetLastWin32Error();
        if(h.IsInvalid){h.Dispose();throw new Win32Exception(err,"OpenSCManager");} return h;
    }
    private static Handle Open(Handle manager, string name, uint access) {
        if(name!="bits" && name!="wuauserv" && name!="cryptsvc") throw new ArgumentException("Service not allowed");
        Handle h=OpenServiceW(manager,name,access); int err=Marshal.GetLastWin32Error();
        if(h.IsInvalid){h.Dispose();throw new Win32Exception(err,"OpenService "+name);} return h;
    }
    public static Status Query(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,4)) {
            Status s; uint needed;
            if(!QueryServiceStatusEx(h,0,out s,(uint)Marshal.SizeOf(typeof(Status)),out needed)) throw new Win32Exception(Marshal.GetLastWin32Error(),"QueryServiceStatusEx "+name);
            if(s.State<1 || s.State>7) throw new InvalidOperationException("Unknown SCM state");
            return s;
        }
    }
    public static void Stop(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,32)) {
            BasicStatus s;
            if(!ControlService(h,1,out s)) throw new Win32Exception(Marshal.GetLastWin32Error(),"ControlService STOP "+name);
        }
    }
    public static void Start(string name) {
        using(Handle m=Manager()) using(Handle h=Open(m,name,16)) {
            if(!StartServiceW(h,0,IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(),"StartService "+name);
        }
    }
}
'@

$script:NativeSource=@'
// WURA production cache identity adapter; Windows-only.
// Fixed Windows cache names only. No arbitrary path input.
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;
using System.Text;

public sealed class WuraCacheIdentity : IDisposable {
    const uint ListDirectory=0x1, ReadAttributes=0x80, Delete=0x10000, ShareReadWrite=3, ShareAll=7;
    const uint PinAccess=ListDirectory|ReadAttributes;
    const int SharingViolation=32;
    const uint OpenExisting=3, BackupSemantics=0x02000000, OpenReparse=0x00200000;
    const uint DirectoryAttribute=0x10, ReparseAttribute=0x400;
    [StructLayout(LayoutKind.Sequential)]
    struct FileInfo {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh,
            WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileInfo info);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out] byte[] buffer,uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,IntPtr buffer,uint size);
    readonly List<SafeFileHandle> pins=new List<SafeFileHandle>();
    readonly string root;
    readonly string rootIdentity;
    readonly string currentName, backupName, savedName;
    bool disposed;
    public string Root { get { return root; } }
    public string RootIdentity { get { CheckRoot(); return rootIdentity; } }
    static SafeFileHandle Open(string p,uint access,uint share,bool absentOK) {
        SafeFileHandle h=CreateFileW(p,access,share,IntPtr.Zero,OpenExisting,BackupSemantics|OpenReparse,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();if(absentOK && err==2)return null;throw new Win32Exception(err,"Open directory: "+p);}
        try { FileInfo i=Info(h); if((i.Attributes&DirectoryAttribute)==0||(i.Attributes&ReparseAttribute)!=0)throw new IOException("Non-directory or reparse: "+p);return h; }
        catch {h.Dispose();throw;}
    }
    static FileInfo Info(SafeFileHandle h) { FileInfo i; if(!GetFileInformationByHandle(h,out i))throw new Win32Exception(Marshal.GetLastWin32Error());return i; }
    static string Identity(SafeFileHandle h) {
        FileInfo i=Info(h);
        if((i.Attributes&DirectoryAttribute)==0||(i.Attributes&ReparseAttribute)!=0)throw new IOException("Not a safe directory");
        byte[] b=new byte[24]; // FILE_ID_INFO: volume serial + 128-bit file ID
        if(!GetFileInformationByHandleEx(h,18,b,(uint)b.Length))throw new Win32Exception(Marshal.GetLastWin32Error(),"FileIdInfo unavailable");
        bool zero=true; for(int k=8;k<24;k++)if(b[k]!=0)zero=false;
        if(zero)throw new IOException("Zero file identity");
        return BitConverter.ToString(b).Replace("-","")+":"+i.CreationHigh.ToString("X8")+i.CreationLow.ToString("X8");
    }
    // Only the two fixed Windows Update directories, never a caller-supplied path.
    public WuraCacheIdentity(string tag,string backupStamp,string savedStamp) : this(tag,backupStamp,savedStamp,false) {}
    public WuraCacheIdentity(string tag,string backupStamp,string savedStamp,bool backupIsSaved) {
        if(tag!="SD"&&tag!="CR")throw new ArgumentException("Cache tag");
        if(!System.Text.RegularExpressions.Regex.IsMatch(backupStamp??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z"))throw new ArgumentException("Backup stamp");
        if(!System.Text.RegularExpressions.Regex.IsMatch(savedStamp??"",@"\A[0-9]{8}_[0-9]{6}_[0-9]{1,5}\z"))throw new ArgumentException("Saved stamp");
        string win=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if(!String.Equals(win,Path.GetFullPath(Environment.GetEnvironmentVariable("SystemRoot")),StringComparison.OrdinalIgnoreCase))throw new IOException("Windows root mismatch");
        root=tag=="SD"?win:Path.Combine(win,"System32");
        currentName=tag=="SD"?"SoftwareDistribution":"catroot2";
        backupName=currentName+(backupIsSaved?".WURA_SAVED_":".WURA_")+backupStamp;
        savedName=currentName+".WURA_SAVED_"+savedStamp;
        if(root.StartsWith("\\\\",StringComparison.Ordinal)||!new DriveInfo(Path.GetPathRoot(root)).DriveFormat.Equals("NTFS",StringComparison.OrdinalIgnoreCase))throw new IOException("Local NTFS required");
        var ancestors=new List<string>();for(DirectoryInfo p=new DirectoryInfo(root);p!=null;p=p.Parent)ancestors.Add(p.FullName);
        ancestors.Reverse();
        try {
            foreach(string p in ancestors)pins.Add(Open(p,PinAccess,ShareReadWrite,false));
            rootIdentity=Identity(pins[pins.Count-1]);
            // Same share-access denial as the native-tested fixture.
            CheckRoot();
        } catch {Dispose();throw;}
    }
    void CheckRoot() {
        if(disposed)throw new ObjectDisposedException("WuraCacheIdentity");
        using(SafeFileHandle h=Open(root,ReadAttributes,ShareAll,false)){
            if(Identity(h)!=rootIdentity)throw new IOException("Fixture root identity changed");
        }
    }
    public string PathFor(string name) {
        CheckRoot();
        switch(name){case "current":return Path.Combine(root,currentName);case "backup":return Path.Combine(root,backupName);case "preserved":return Path.Combine(root,savedName);default:throw new ArgumentException("Fixed cache name only");}
    }
    public string Id(string name) {
        using(SafeFileHandle h=Open(PathFor(name),ReadAttributes,ShareAll,true)){return h==null?"ABSENT":Identity(h);}
    }
    public void Move(string source,string destination,string expected) {
        string src=PathFor(source),dst=PathFor(destination);
        if(src==dst||String.IsNullOrEmpty(expected)||expected=="ABSENT")throw new ArgumentException("Invalid move");
        // DELETE access, deny shared DELETE: subsequent path replacement is not allowed while source is pinned.
        using(SafeFileHandle h=Open(src,ReadAttributes|Delete,ShareReadWrite,false)){
            if(!String.Equals(Identity(h),expected,StringComparison.Ordinal))throw new IOException("Source identity mismatch");
            if(Id(destination)!="ABSENT")throw new IOException("Destination occupied");
            byte[] name=Encoding.Unicode.GetBytes(dst+"\0");
            // FILE_RENAME_INFO alignment: x86 RootDirectory=4, length=8, name=12;
            // x64 RootDirectory=8, length=16, name=20. Zero ReplaceIfExists and RootDirectory.
            int rootOffset=IntPtr.Size==8?8:4, lenOffset=rootOffset+IntPtr.Size, nameOffset=lenOffset+4;
            int size=Math.Max(nameOffset+name.Length,IntPtr.Size==8?24:16);
            IntPtr mem=Marshal.AllocHGlobal(size);
            try {
                for(int k=0;k<size;k++)Marshal.WriteByte(mem,k,0);
                Marshal.WriteInt32(mem,lenOffset,name.Length-2);
                Marshal.Copy(name,0,IntPtr.Add(mem,nameOffset),name.Length);
                if(!SetFileInformationByHandle(h,3,mem,(uint)size))throw new Win32Exception(Marshal.GetLastWin32Error(),"Rename failed");
            } finally {Marshal.FreeHGlobal(mem);}
            if(Identity(h)!=expected||Id(destination)!=expected||Id(source)!="ABSENT")throw new IOException("Rename postcondition uncertain");
        }
    }
    public void Dispose(){if(disposed)return;disposed=true;for(int i=pins.Count-1;i>=0;i--)if(pins[i]!=null)pins[i].Dispose();pins.Clear();}
}

'@

$script:TransactionStarted=$false
try {
    if($env:WURA_CACHE_ACTION -ceq 'REPORT'){Show-RecoveryRecords;exit 0}
    Initialize-ProductionContext
    # CodeDom on Windows PowerShell must not compile elevated code in a user-writable TEMP.
    $env:TEMP=$script:Work;$env:TMP=$script:Work
    Add-Type -TypeDefinition $script:NativeSource -Language CSharp -ErrorAction Stop
    if($env:WURA_CACHE_ACTION -cin @('ADV_RESET','CR_ROLLBACK','SCM_PROBE')){
        Add-Type -TypeDefinition $script:ScmSource -Language CSharp -ErrorAction Stop
        exit ([int](Invoke-SingleCritical $env:WURA_CACHE_ACTION $env:RESETSTAMP))
    }
    if($env:WURA_CACHE_ACTION -ceq 'PROTECTED_TEST'){exit ([int](Invoke-ProtectedSelfTest))}
    $rc=Invoke-ProductionAction $env:WURA_CACHE_ACTION $env:CACHE_TAG $env:RESETSTAMP
    exit ([int]$rc)
} catch {
    Write-Host ('[CACHE TRANSACTION] '+$_.Exception.Message)
    if($script:TransactionStarted -or $env:WURA_CACHE_ACTION -eq 'COMPENSATE'){exit 2}
    exit 1
}
:WURA_CACHE_PAYLOAD_END
:WURA_WORKSPACE_PAYLOAD
$ErrorActionPreference='Stop';$mutex=$null;$owns=$false;try{$mutex=[Threading.Mutex]::new($false,'Global\WURA_RC15_Bootstrap');try{$owns=$mutex.WaitOne(15000)}catch [Threading.AbandonedMutexException]{$owns=$true};if(-not $owns){throw 'Bootstrap busy'};$a=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$y=[Security.Principal.SecurityIdentifier]::new('S-1-5-18');$trusted=@($a.Value,$y.Value);$base=[Environment]::GetFolderPath('CommonApplicationData');if([IO.Path]::GetFullPath($base) -ne [IO.Path]::GetFullPath($env:ProgramData)){throw 'ProgramData mismatch'};$root=Join-Path $base 'WindowsUpdateRepairAssistant.Secure';if($root -ne $env:WURA_SECURE_ROOT -or $env:WURA_SESSION_ID -notmatch '^\d{1,5}(_\d{1,5}){3}$'){throw 'Path or session mismatch'};function CheckParents([string]$p){$paths=@();$q=[IO.Path]::GetFullPath($p);while($true){$paths+=$q;$parent=[IO.Directory]::GetParent($q);if($null -eq $parent){break};$q=$parent.FullName};for($i=$paths.Count-1;$i -ge 0;$i--){$q=$paths[$i];try{$attr=[IO.File]::GetAttributes($q)}catch{throw ('Cannot read ancestor attributes: '+$q+' | '+$_.Exception.Message)};if($attr -band [IO.FileAttributes]::ReparsePoint){throw ('Reparse ancestor: '+$q)};if(-not ($attr -band [IO.FileAttributes]::Directory)){throw ('Non-directory ancestor: '+$q)}}};CheckParents $base;$ba=Get-Acl -LiteralPath $base;foreach($r in $ba.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $trusted -and -not ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($r.FileSystemRights -band [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles)){throw 'Untrusted parent delete-child right'}};$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetOwner($a);$acl.SetAccessRuleProtection($true,$false);foreach($sid in @($a,$y)){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$acl.AddAccessRule($rule)};function SecureDir([string]$p){[void][IO.Directory]::CreateDirectory($p,$acl);CheckParents $p;$dacl=Get-Acl -LiteralPath $p;if(-not $dacl.AreAccessRulesProtected -or $dacl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Untrusted owner or inherited ACL'};$rules=@($dacl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));foreach($r in $rules){if($r.IdentityReference.Value -notin $trusted -or $r.AccessControlType -ne 'Allow'){throw 'Unexpected ACL'}};foreach($sid in $trusted){if(-not @($rules|Where-Object{$_.IdentityReference.Value -eq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl -and $_.PropagationFlags -eq 'None' -and ($_.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) -and ($_.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit)}).Count){throw 'Required ACL missing'}}};SecureDir $root;$session=Join-Path $root ('Session_'+$env:WURA_SESSION_ID);if($session -ne $env:APPDIR){throw 'Session mismatch'};
$lock=Join-Path $root 'Active.session'
function CheckFile([string]$q){
    $attr=[IO.File]::GetAttributes($q)
    if(($attr -band [IO.FileAttributes]::ReparsePoint) -or ($attr -band [IO.FileAttributes]::Directory)){throw 'Unsafe recovery file'}
    $fa=Get-Acl -LiteralPath $q
    if($fa.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Untrusted recovery file owner'}
    foreach($r in $fa.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -ne 'Allow' -or $r.IdentityReference.Value -notin $trusted){throw 'Unexpected recovery file ACL'}}
}
function ProtectFileOwner([string]$q){
    $fa=Get-Acl -LiteralPath $q
    $fa.SetOwner($a)
    Set-Acl -LiteralPath $q -AclObject $fa -ErrorAction Stop
    CheckFile $q
}
$boot=(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
if($null -eq $boot){throw 'Boot time unavailable'}
$bootTicks=$boot.ToUniversalTime().Ticks
# Capture the actual parent CMD, not a PID guessed from its command line.
$selfProc=@(Get-CimInstance Win32_Process -Filter ('ProcessId='+[string]$PID) -ErrorAction Stop)
if($selfProc.Count -ne 1 -or $selfProc[0].ParentProcessId -le 0){throw 'Cannot determine session owner'}
$parentProc=@(Get-CimInstance Win32_Process -Filter ('ProcessId='+[string]$selfProc[0].ParentProcessId) -ErrorAction Stop)
if($parentProc.Count -ne 1 -or $parentProc[0].Name -ne 'cmd.exe' -or $null -eq $parentProc[0].CreationDate){throw 'Parent CMD identity unavailable'}
$ownerPid=[uint32]$parentProc[0].ProcessId
$ownerTicks=$parentProc[0].CreationDate.ToUniversalTime().Ticks
if($ownerTicks -lt $bootTicks){throw 'Owner predates current boot'}
if(Test-Path -LiteralPath $lock){
    CheckFile $lock
    $old=[IO.File]::ReadAllText($lock,[Text.Encoding]::ASCII)
    if($old -notmatch '^\d{1,5}(_\d{1,5}){3}$'){throw 'Invalid previous session ID'}
    $oldSession=Join-Path $root ('Session_'+$old)
    $oldLogs=Join-Path $oldSession 'Logs'
    CheckParents $oldLogs
    SecureDir $oldSession
    SecureDir $oldLogs
    $journal=Join-Path $oldLogs 'MutationJournal.txt'
    CheckFile $journal
    $li=Get-Item -LiteralPath $lock
    $ji=Get-Item -LiteralPath $journal
    $oldLockTicks=$li.LastWriteTimeUtc.Ticks
    $oldJournalTicks=$ji.LastWriteTimeUtc.Ticks
    $rows=@([IO.File]::ReadAllLines($journal,[Text.Encoding]::ASCII))
    if($rows.Count -lt 1 -or $rows[0] -notmatch '^\S+ SESSION OPEN Stamp= InitialBITS=UNKNOWN InitialWU=UNKNOWN InitialCrypt=UNKNOWN CacheBITS=UNKNOWN CacheWU=UNKNOWN$'){throw 'Previous journal start invalid'}
    $oldOwner=Join-Path $oldSession 'Owner.txt'
    $previousBoot=($li.CreationTimeUtc.Ticks -lt $bootTicks -and $oldLockTicks -lt $bootTicks -and $oldJournalTicks -lt $bootTicks)
    if(Test-Path -LiteralPath $oldOwner){
        CheckFile $oldOwner
        $ownerRows=@([IO.File]::ReadAllLines($oldOwner,[Text.Encoding]::ASCII))
        if($ownerRows.Count -ne 3 -or $ownerRows[0] -notmatch '^PID=([1-9][0-9]{0,9})$'){throw 'Invalid previous owner PID'}
        [uint32]$oldPid=0
        if(-not [uint32]::TryParse($Matches[1],[ref]$oldPid)){throw 'Owner PID overflow'}
        if($ownerRows[1] -notmatch '^CREATED_UTC_TICKS=([1-9][0-9]{0,18})$'){throw 'Invalid previous owner creation time'}
        [long]$oldCreated=0
        if(-not [long]::TryParse($Matches[1],[ref]$oldCreated)){throw 'Owner creation time overflow'}
        if($ownerRows[2] -notmatch '^BOOT_UTC_TICKS=([1-9][0-9]{0,18})$'){throw 'Invalid previous owner boot time'}
        [long]$oldBoot=0
        if(-not [long]::TryParse($Matches[1],[ref]$oldBoot)){throw 'Owner boot time overflow'}
        if($oldCreated -lt $oldBoot -or $oldCreated -gt $oldLockTicks -or $oldBoot -gt $bootTicks){throw 'Inconsistent previous owner times'}
        # Only a final durable idle or close record allows recovery. A busy/partial operation stays locked.
        if($rows[-1] -notmatch '^\S+ SESSION (MENU_IDLE|CLOSE) Stamp=[0-9_A-Z]* InitialBITS=(YES|NO|UNKNOWN) InitialWU=(YES|NO|UNKNOWN) InitialCrypt=(YES|NO|UNKNOWN) CacheBITS=(YES|NO|UNKNOWN) CacheWU=(YES|NO|UNKNOWN)$'){throw 'Previous operation not certified idle; recovery review required'}
        if($oldBoot -eq $bootTicks){
            $oldProc=@(Get-CimInstance Win32_Process -Filter ('ProcessId='+[string]$oldPid) -ErrorAction Stop)
            if($oldProc.Count -gt 1){throw 'Ambiguous owner PID'}
            if($oldProc.Count -eq 1){
                if($null -eq $oldProc[0].CreationDate){throw 'Cannot verify old process identity'}
                if($oldProc[0].CreationDate.ToUniversalTime().Ticks -eq $oldCreated){throw 'Previous owner process still active; close it first'}
            }
            $mode='SAME_BOOT_IDLE_OWNER_GONE'
        }elseif($previousBoot){$mode='PREVIOUS_BOOT_IDLE'}else{throw 'Boot evidence inconsistent'}
    }else{
        # RC14 legacy: no owner metadata and incomplete journal coverage. Never recover in current boot.
        if(-not $previousBoot){throw 'Legacy session from current boot; full restart or review required'}
        if($rows.Count -ne 1){throw 'Legacy journal not OPEN-only; recovery review required'}
        $mode='PREVIOUS_BOOT_LEGACY_OPEN_ONLY'
    }
    if($env:WURA_RECOVER_STALE -ne 'YES'){Write-Host ('[WORKSPACE] Recovery candidate '+$old+' Mode='+$mode);exit 42}
    # All checks are repeated on second startup under the bootstrap mutex.
    if([IO.File]::ReadAllText($lock,[Text.Encoding]::ASCII) -cne $old){throw 'Lock changed'}
    if((Get-Item -LiteralPath $lock).LastWriteTimeUtc.Ticks -ne $oldLockTicks -or (Get-Item -LiteralPath $journal).LastWriteTimeUtc.Ticks -ne $oldJournalTicks){throw 'Recovery evidence changed'}
    $archive=Join-Path $root ('Active.session.stale.'+$old+'.'+[Guid]::NewGuid().ToString('N')+'.bak')
    [IO.File]::Move($lock,$archive)
    Write-Host ('[WORKSPACE] Previous lock archived: '+$archive)
}
if(Test-Path -LiteralPath $session){throw 'Session collision'}
$f=[IO.File]::Open($lock,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$b=[Text.Encoding]::ASCII.GetBytes($env:WURA_SESSION_ID);$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
ProtectFileOwner $lock
SecureDir $session
foreach($n in @('Logs','Backups','Work')){SecureDir (Join-Path $session $n)}
$ownerFile=Join-Path $session 'Owner.txt'
$ob=[Text.Encoding]::ASCII.GetBytes(('PID='+$ownerPid+[Environment]::NewLine+'CREATED_UTC_TICKS='+$ownerTicks+[Environment]::NewLine+'BOOT_UTC_TICKS='+$bootTicks+[Environment]::NewLine))
$f=[IO.File]::Open($ownerFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$f.Write($ob,0,$ob.Length);$f.Flush($true)}finally{$f.Dispose()}
ProtectFileOwner $ownerFile
$j=Join-Path $session 'Logs\MutationJournal.txt'
$f=[IO.File]::Open($j,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$f.Flush($true)}finally{$f.Dispose()}
ProtectFileOwner $j
exit 0
}catch{Write-Host ('[WORKSPACE] '+$_.Exception.Message);exit 1}finally{if($owns){$mutex.ReleaseMutex()};if($null -ne $mutex){$mutex.Dispose()}}
:WURA_PS_PAYLOAD
$ErrorActionPreference='Stop'
$script:total=0
$script:failed=0
$script:report=$null
function Log([string]$message) {
    Write-Host $message
    if ($null -ne $script:report) { [IO.File]::AppendAllText($script:report,$message+[Environment]::NewLine,[Text.Encoding]::ASCII) }
}
function Result([string]$name,[bool]$ok,[string]$detail) {
    $script:total++
    if ($ok) { Log ('[PASS] '+$name+' | '+$detail) }
    else { $script:failed++; Log ('[FAIL MOTORE] '+$name+' | '+$detail) }
}
function Native([string]$exe,[string]$arguments,[string]$directory,[hashtable]$vars) {
    $si=New-Object System.Diagnostics.ProcessStartInfo
    $si.FileName=$exe
    $si.Arguments=$arguments
    $si.WorkingDirectory=$directory
    $si.UseShellExecute=$false
    $si.RedirectStandardOutput=$true
    $si.RedirectStandardError=$true
    $si.CreateNoWindow=$true
    foreach($key in $vars.Keys) { $si.EnvironmentVariables[[string]$key]=[string]$vars[$key] }
    $p=New-Object System.Diagnostics.Process
    $p.StartInfo=$si
    try {
        if (-not $p.Start()) { throw 'Avvio processo fallito' }
        $outTask=$p.StandardOutput.ReadToEndAsync()
        $errTask=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'Timeout processo di test' }
        $p.WaitForExit()
        return [pscustomobject]@{RC=$p.ExitCode;Out=$outTask.GetAwaiter().GetResult();Err=$errTask.GetAwaiter().GetResult()}
    } finally { $p.Dispose() }
}
function MapText([string]$content) {
    $map=@{}
    foreach($line in ($content -split '\r?\n')) {
        if ($line -eq '') { continue }
        if ($line -notmatch '^([A-Z_]+)=(.*)$') { throw ('Risposta non riconosciuta: '+$line) }
        $k=$Matches[1]; $v=$Matches[2]
        if ($map.ContainsKey($k)) { throw ('Risposta duplicata: '+$k) }
        $map.Add($k,$v)
    }
    return ,$map
}
function NewDir([string]$name) {
    $path=[IO.Path]::Combine($script:work,$name)
    if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { throw 'Fixture gia esistente' }
    [void][IO.Directory]::CreateDirectory($path)
    return $path
}
function HashBytes([byte[]]$bytes) {
    $h=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() }
}
function WriteVerified([string]$path,[byte[]]$bytes,[string]$expected) {
    if ((HashBytes $bytes) -ne $expected) { throw 'Checksum payload errato' }
    [IO.File]::WriteAllBytes($path,$bytes)
    if ((HashBytes ([IO.File]::ReadAllBytes($path))) -ne $expected) { throw 'Checksum file scritto errato' }
}
function CmdCase([string]$name,[string]$data,[int]$inputRC,[int]$expectRC,[string]$expectH,[string]$expectR,[bool]$missing=$false) {
    $dir=NewDir ('cmd_'+$name)
    $file=[IO.Path]::Combine($dir,'helper_result.txt')
    if (-not $missing) { [IO.File]::WriteAllText($file,$data,[Text.Encoding]::ASCII) }
    [IO.File]::WriteAllBytes([IO.Path]::Combine($dir,'parser.bat'),$script:cmdBytes)
    $r=Native $script:cmd '/d /v:off /c parser.bat' $dir @{WORKFILE='helper_result.txt';COMP_RC=[string]$inputRC;PS=$script:psExe}
    $m=MapText $r.Out
    if ($m.Count -ne 3 -or -not $m.ContainsKey('RC') -or -not $m.ContainsKey('HEALTH') -or -not $m.ContainsKey('RESTART')) { throw ('Output harness CMD incompleto: '+$name+' '+$r.Err+' '+$r.Out) }
    $ok=($r.RC -eq $expectRC -and $m['RC'] -eq [string]$expectRC -and $m['HEALTH'] -ceq $expectH -and $m['RESTART'] -ceq $expectR)
    Result ('CMD_'+$name) $ok ('atteso='+$expectRC+'/'+$expectH+'/'+$expectR+' osservato='+$r.RC+'/'+$m['HEALTH']+'/'+$m['RESTART'])
}
function Section([string]$name) {
    $pattern='(?ms)^:'+ [regex]::Escape($name) +'\r\n.*?(?=^:[A-Za-z0-9_]+\r\n|\z)'
    $m=[regex]::Match($script:sourceText,$pattern)
    if(-not $m.Success){throw ('Routine assente: '+$name)}
    return $m.Value
}
function Normalize([string]$text) { $text=$text.Replace('@@LABEL@@',':'); return ($text -replace '\r?\n',"`r`n") }
function ResetCase([string]$name,[string]$entry,[hashtable]$values,[string]$expected) {
    $dir=NewDir ('reset_'+$name)
    $v=@{CASE_ENTRY=$entry;MOCK_SD='OK';MOCK_CR='OK';MOCK_STOP='NONE';MOCK_ROLLBACK='OK';MOCK_OBS='NORMAL';MOCK_JOURNAL='OK';MOCK_RESTORE='OK';MOCK_FINAL='OK';CACHE_ADVANCED='UNSET';WURA_RECOVERY_REQUIRED='NO';RESETSTAMP='1234';WORKFILE='work.txt';LOG='log.txt';ORIG_BITS_RUNNING='YES';ORIG_WUA_RUNNING='NO';ORIG_CRYPT_RUNNING='YES';WUA_WAS_RUNNING='NO';BITS_WAS_RUNNING='YES'}
    foreach($k in $values.Keys){$v[$k]=$values[$k]}
    [IO.File]::WriteAllText([IO.Path]::Combine($dir,'test.bat'),$script:resetText,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText([IO.Path]::Combine($dir,'work.txt'),'', [Text.Encoding]::ASCII)
    $r=Native $script:cmd '/d /v:off /c test.bat' $dir $v
    $lines=@($r.Out -split '\r?\n' | Where-Object {$_ -like 'RESULT=*'})
    if($lines.Count -ne 1){throw ('Risposta harness reset non valida: '+$name+' '+$r.Out+' '+$r.Err)}
    $actual=$lines[0].Substring(7)
    Result ('RESET_'+$name) ($actual -ceq $expected -and [string]$r.RC -eq ($expected -split '/')[0]) ('atteso='+$expected+' osservato='+$actual+' RC='+$r.RC)
}
function TestResetCases {
    # Only orchestration routines are included; all service and filesystem effects are stubs.
    $names=@('RenameUpdateCachesConservative','RenameUpdateCaches','CACHE_ROLLBACK_FAILED','RenameOneCache','VerifyOneService','RestoreConservativeServicesOriginal','RestoreUpdateServicesOriginal','RestoreWUCacheServices')
    $body=''
    foreach($n in $names){$body+=(Section $n)+"`r`n"}
    $rollback='call :CacheIdentityAction COMPENSATE >"%WORKFILE%" 2>&1'
    $move='call :CacheIdentityAction RENAME >"%WORKFILE%" 2>&1'
    foreach($line in @($rollback,$move)){if(([regex]::Matches($body,[regex]::Escape($line))).Count -ne 1){throw 'Rename fixture isolation mismatch'}}
    $body=$body.Replace($rollback,'call :MockRollback').Replace($move,'call :MockRename')
    # Defense in depth: no real mutation commands or external scripts in the extracted routines.
    if($body -match '(?im)^\s*(ren|rename|sc(?:\.exe)?|net(?:\.exe)?|netsh|dism(?:\.exe)?|sfc(?:\.exe)?|cscript(?:\.exe)?|powershell(?:\.exe)?|rd|rmdir|move|copy|start)\s'){throw 'Comando reale nel sandbox reset'}
    $prefix=@'
@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "ERRORLEVEL="
set "CACHE_ADVANCED=UNSET"
set "SD_RENAMED=NO"
set "CR_RENAMED=NO"
set "CONS_SD_RENAMED=NO"
set "CONS_CR_RENAMED=NO"
set "CACHE_ROLLBACK=NOT_NEEDED"
set "SD_STATE=ORIGINAL_ONLY"
set "CR_STATE=ORIGINAL_ONLY"
set "MOCK_CRYPT_CALLS=0"
set "MOCK_MOVES=0"
set "MOCK_ROLLBACKS=0"
set "MOCK_VERIFY_CALLS=0"
if /I "%CASE_ENTRY%"=="CONS" goto :CASE_CONS
if /I "%CASE_ENTRY%"=="ADV" goto :CASE_ADV
if /I "%CASE_ENTRY%"=="RESTORE_CONS" goto :CASE_RESTORE_CONS
if /I "%CASE_ENTRY%"=="RESTORE_ADV" goto :CASE_RESTORE_ADV
if /I "%CASE_ENTRY%"=="RESTORE_WU" goto :CASE_RESTORE_WU
exit /b 99
@@LABEL@@CASE_CONS
call :RenameUpdateCachesConservative
set "CASE_RC=!ERRORLEVEL!"
set "SD_RENAMED=!CONS_SD_RENAMED!"
set "CR_RENAMED=!CONS_CR_RENAMED!"
goto :CASE_RESULT
@@LABEL@@CASE_ADV
call :RenameUpdateCaches
set "CASE_RC=!ERRORLEVEL!"
goto :CASE_RESULT
@@LABEL@@CASE_RESTORE_CONS
call :RestoreConservativeServicesOriginal
set "CASE_RC=!ERRORLEVEL!"
goto :CASE_RESULT
@@LABEL@@CASE_RESTORE_ADV
call :RestoreUpdateServicesOriginal
set "CASE_RC=!ERRORLEVEL!"
goto :CASE_RESULT
@@LABEL@@CASE_RESTORE_WU
call :RestoreWUCacheServices
set "CASE_RC=!ERRORLEVEL!"
goto :CASE_RESULT
@@LABEL@@CASE_RESULT
echo RESULT=!CASE_RC!/!CACHE_ADVANCED!/!SD_RENAMED!/!CR_RENAMED!/!CACHE_ROLLBACK!/!WURA_RECOVERY_REQUIRED!/!MOCK_CRYPT_CALLS!/!MOCK_MOVES!/!MOCK_ROLLBACKS!/!MOCK_VERIFY_CALLS!
exit /b !CASE_RC!
'@
    $stubs=@'
@@LABEL@@ObserveCachePaths
if /I "!CACHE_TAG!"=="SD" set "CACHE_PATH_STATE=!SD_STATE!"
if /I "!CACHE_TAG!"=="CR" set "CACHE_PATH_STATE=!CR_STATE!"
if /I "!MOCK_OBS!"=="BOTH_ROLLBACK" if /I "!CACHE_TAG!"=="SD" if "!MOCK_MOVES!"=="2" set "CACHE_PATH_STATE=BOTH"
exit /b 0
@@LABEL@@ConfirmStoppedSet
if /I "!MOCK_STOP!"=="GROUP" exit /b 1
exit /b 0
@@LABEL@@WaitServiceStopped
if /I "%~1"=="cryptsvc" set /a MOCK_CRYPT_CALLS+=1
if /I "%~1"=="cryptsvc" if /I "!MOCK_STOP!"=="CRYPT_ROLLBACK" if !MOCK_CRYPT_CALLS! GEQ 3 exit /b 1
if /I "%~1"=="!MOCK_STOP!" exit /b 1
exit /b 0
@@LABEL@@WriteMutationIntent
if /I "!MOCK_JOURNAL!"=="FAIL" exit /b 1
exit /b 0
@@LABEL@@MockRename
set /a MOCK_MOVES+=1
set "MOCK_EFFECT=!MOCK_SD!"
if /I "!CACHE_TAG!"=="CR" set "MOCK_EFFECT=!MOCK_CR!"
if /I "!MOCK_EFFECT!"=="FAIL" exit /b 1
if /I "!MOCK_EFFECT!"=="UNCERTAIN" exit /b 2
if /I "!MOCK_EFFECT!"=="AMBIGUOUS" (
  if /I "!CACHE_TAG!"=="SD" set "SD_STATE=BOTH"
  if /I "!CACHE_TAG!"=="CR" set "CR_STATE=BOTH"
  exit /b 0
)
if /I "!CACHE_TAG!"=="SD" set "SD_STATE=BACKUP_ONLY"
if /I "!CACHE_TAG!"=="CR" set "CR_STATE=BACKUP_ONLY"
exit /b 0
@@LABEL@@MockRollback
set /a MOCK_ROLLBACKS+=1
if /I "!MOCK_ROLLBACK!"=="FAIL" exit /b 1
set "SD_STATE=ORIGINAL_ONLY"
exit /b 0
@@LABEL@@RestoreOneService
if /I "!MOCK_RESTORE!"=="%~1" exit /b 1
exit /b 0
@@LABEL@@ProbeServiceState
set /a MOCK_VERIFY_CALLS+=1
set "SVC_PROBE_STATE=Running"
if /I "%~1"=="wuauserv" set "SVC_PROBE_STATE=Stopped"
if /I "!MOCK_FINAL!"=="%~1" set "SVC_PROBE_STATE=Paused"
if /I "!MOCK_FINAL!"=="UNKNOWN" exit /b 1
exit /b 0
@@LABEL@@Log
exit /b 0
'@
    $script:resetText=(Normalize $prefix)+"`r`n"+$body+(Normalize $stubs)+"`r`n"
    ResetCase 'CONS_OK' 'CONS' @{} '2/NO/YES/NO/NOT_NEEDED/NO/0/1/0/0'
    ResetCase 'CONS_CR_EXCLUDED' 'CONS' @{MOCK_CR='FAIL'} '2/NO/YES/NO/NOT_NEEDED/NO/0/1/0/0'
    ResetCase 'CONS_SD_FAIL' 'CONS' @{MOCK_SD='FAIL'} '1/NO/NO/NO/NOT_NEEDED/NO/0/1/0/0'
    ResetCase 'CONS_SD_UNCERTAIN' 'CONS' @{MOCK_SD='UNCERTAIN'} '1/NO/UNKNOWN/NO/NOT_NEEDED/YES/0/1/0/0'
    ResetCase 'CONS_SD_AMBIGUOUS' 'CONS' @{MOCK_SD='AMBIGUOUS'} '1/NO/UNKNOWN/NO/NOT_NEEDED/YES/0/1/0/0'
    ResetCase 'ADV_OK' 'ADV' @{} '0/YES/YES/YES/NOT_NEEDED/NO/2/2/0/0'
    ResetCase 'ADV_CRYPT_NOT_STOPPED' 'ADV' @{MOCK_STOP='cryptsvc'} '1/YES/NO/NO/NOT_NEEDED/NO/1/0/0/0'
    ResetCase 'ADV_FINAL_GATE_NOT_STOPPED' 'ADV' @{MOCK_STOP='GROUP'} '1/YES/NO/NO/NOT_NEEDED/NO/1/0/0/0'
    ResetCase 'ADV_SD_FAIL' 'ADV' @{MOCK_SD='FAIL'} '1/YES/NO/NO/NOT_NEEDED/NO/1/1/0/0'
    ResetCase 'ADV_SD_AMBIGUOUS' 'ADV' @{MOCK_SD='AMBIGUOUS'} '2/YES/UNKNOWN/NO/NOT_NEEDED/YES/1/1/0/0'
    ResetCase 'ADV_CR_ROLLBACK_OK' 'ADV' @{MOCK_CR='FAIL'} '1/YES/NO/NO/VERIFIED/NO/3/2/1/0'
    ResetCase 'ADV_CR_ROLLBACK_FAIL' 'ADV' @{MOCK_CR='FAIL';MOCK_ROLLBACK='FAIL'} '2/YES/YES/NO/ROLLBACK_FAILED/YES/3/2/1/0'
    ResetCase 'ADV_CR_AMBIGUOUS' 'ADV' @{MOCK_CR='AMBIGUOUS'} '2/YES/YES/UNKNOWN/NOT_SAFE/YES/2/2/0/0'
    ResetCase 'ADV_CR_ROLLBACK_CRYPT' 'ADV' @{MOCK_CR='FAIL';MOCK_STOP='CRYPT_ROLLBACK'} '2/YES/YES/NO/ROLLBACK_FAILED/YES/3/2/0/0'
    ResetCase 'ADV_CR_RECREATED' 'ADV' @{MOCK_CR='FAIL';MOCK_OBS='BOTH_ROLLBACK'} '2/YES/YES/NO/ROLLBACK_FAILED/YES/2/2/0/0'
    ResetCase 'ADV_JOURNAL_FAIL' 'ADV' @{MOCK_JOURNAL='FAIL'} '1/YES/NO/NO/NOT_NEEDED/NO/1/0/0/0'
    ResetCase 'RESTORE_CONS_OK' 'RESTORE_CONS' @{} '0/UNSET/NO/NO/NOT_NEEDED/NO/0/0/0/2'
    ResetCase 'RESTORE_CONS_CHANGED' 'RESTORE_CONS' @{MOCK_FINAL='bits'} '1/UNSET/NO/NO/NOT_NEEDED/YES/0/0/0/2'
    ResetCase 'RESTORE_ADV_OK' 'RESTORE_ADV' @{} '0/UNSET/NO/NO/NOT_NEEDED/NO/0/0/0/3'
    ResetCase 'RESTORE_ADV_FAIL' 'RESTORE_ADV' @{MOCK_RESTORE='cryptsvc'} '1/UNSET/NO/NO/NOT_NEEDED/YES/0/0/0/3'
    ResetCase 'RESTORE_WU_OK' 'RESTORE_WU' @{} '0/UNSET/NO/NO/NOT_NEEDED/NO/0/0/0/2'
    ResetCase 'RESTORE_WU_UNKNOWN' 'RESTORE_WU' @{MOCK_FINAL='UNKNOWN'} '1/UNSET/NO/NO/NOT_NEEDED/YES/0/0/0/2'
}
function FlowCase([string]$name,[hashtable]$values,[string]$expected) {
    $dir=NewDir ('flow_'+$name)
    $v=@{WORKFILE='work.txt';LOG='log.txt';MOCK_CONSENT='1';MOCK_QUICK='HEALTHY';MOCK_QUICK_RC='0';MOCK_SCAN='HEALTHY';MOCK_SCAN_RC='0';MOCK_SCAN_RESTART='NO';MOCK_REPAIR_RC='0';MOCK_POST='HEALTHY';MOCK_POST_RC='0';MOCK_POST_RESTART='NO';MOCK_REBOOT_AT='0';MOCK_REBOOT_STATE='YES';MOCK_REBOOT_RC='0';MOCK_SFC='CLEAN';MOCK_SFC_RC='0'}
    foreach($k in $values.Keys){$v[$k]=$values[$k]}
    [IO.File]::WriteAllText([IO.Path]::Combine($dir,'test.bat'),$script:flowText,[Text.Encoding]::ASCII)
    $r=Native $script:cmd '/d /v:off /c test.bat' $dir $v
    $lines=@($r.Out -split '\r?\n' | Where-Object {$_ -like 'RESULT=*'})
    if($lines.Count -ne 1 -or $r.RC -ne 0){throw ('Risposta harness flusso non valida: '+$name+' '+$r.Out+' '+$r.Err)}
    $actual=$lines[0].Substring(7)
    Result ('FLOW_'+$name) ($actual -ceq $expected) ('atteso='+$expected+' osservato='+$actual)
}
function TestFlowCases {
    $names=@('DISM_SFC','DISM_SCAN_FAILED','DISM_SCAN_REBOOT_BLOCKED','DISM_RESTORE','DISM_POST_STORE_BLOCKED','DISM_POST_REBOOT_BLOCKED','SFC_ONLY','RUN_SFC','SFC_REBOOT_BLOCKED','DISM_NONREPAIRABLE')
    $body=''
    foreach($n in $names){$body+=(Section $n)+"`r`n"}
    $real='DISM.exe /Online /Cleanup-Image /RestoreHealth >"%WORKFILE%" 2>&1'
    if(([regex]::Matches($body,[regex]::Escape($real))).Count -ne 1){throw 'RestoreHealth fixture isolation mismatch'}
    $body=$body.Replace($real,'call :MockRestore')
    $body=[regex]::Replace($body,'(?im)^\s*choice /C SN [^\r\n]+','call :MockConsent')
    $body=[regex]::Replace($body,'(?im)^[ \t]*(pause|cls)[ \t]*\r?$','rem UI suppressed')
    # Restrict to actual orchestration; no external executable may be called.
    if($body -match '(?im)^\s*(choice|pause|ren|rename|sc(?:\.exe)?|net(?:\.exe)?|netsh|dism(?:\.exe)?|sfc(?:\.exe)?|cscript(?:\.exe)?|powershell(?:\.exe)?|rd|rmdir|move|copy|start)\s'){throw 'Comando reale nel sandbox flusso'}
    $prefix=@'
@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "ERRORLEVEL="
set "SCAN_CALLS=0"
set "RESTORE_CALLS=0"
set "REBOOT_CALLS=0"
set "SFC_CALLS=0"
goto :DISM_SFC
'@
    $stubs=@'
@@LABEL@@MENU
echo RESULT=!SCAN_CALLS!/!RESTORE_CALLS!/!SFC_CALLS!/!SFC_STATUS!/!REBOOT_CALLS!
exit /b 0
@@LABEL@@GetRebootPending
set /a REBOOT_CALLS+=1
set "PENDING_REBOOT=NO"
set "PENDING_REBOOT_SOURCE=MOCK"
if "!REBOOT_CALLS!"=="!MOCK_REBOOT_AT!" (
  set "PENDING_REBOOT=!MOCK_REBOOT_STATE!"
  exit /b !MOCK_REBOOT_RC!
)
exit /b 0
@@LABEL@@GetComponentHealthQuick
set "COMP_HEALTH=!MOCK_QUICK!"
set "COMP_RESTART_NEEDED=NO"
exit /b !MOCK_QUICK_RC!
@@LABEL@@GetComponentHealthDeep
set /a SCAN_CALLS+=1
if "!SCAN_CALLS!"=="1" (
  set "COMP_HEALTH=!MOCK_SCAN!"
  set "COMP_RESTART_NEEDED=!MOCK_SCAN_RESTART!"
  exit /b !MOCK_SCAN_RC!
)
set "COMP_HEALTH=!MOCK_POST!"
set "COMP_RESTART_NEEDED=!MOCK_POST_RESTART!"
exit /b !MOCK_POST_RC!
@@LABEL@@MockRestore
set /a RESTORE_CALLS+=1
>"%WORKFILE%" echo SYNTHETIC RESTORE
exit /b !MOCK_REPAIR_RC!
@@LABEL@@RunSfcPass
set /a SFC_CALLS+=1
set /a SFC_PASSES+=1
set "SFC_STATUS=!MOCK_SFC!"
set "SFC_RC=!MOCK_SFC_RC!"
set "SFC_CLASS_SOURCE=MOCK"
set "SFC_SR_COUNT=0"
exit /b !SFC_RC!
@@LABEL@@MockConsent
exit /b !MOCK_CONSENT!
@@LABEL@@Log
exit /b 0
'@
    $script:flowText=(Normalize $prefix)+"`r`n"+(Normalize $body)+(Normalize $stubs)+"`r`n"
    FlowCase 'HEALTHY' @{} '1/0/1/CLEAN/3'
    FlowCase 'QUICK_FAIL_SCAN_HEALTHY' @{MOCK_QUICK='UNKNOWN';MOCK_QUICK_RC='1'} '1/0/1/CLEAN/3'
    FlowCase 'CONSENT_ZERO' @{MOCK_CONSENT='0'} '0/0/0/UNKNOWN/1'
    FlowCase 'CONSENT_255' @{MOCK_CONSENT='255'} '0/0/0/UNKNOWN/1'
    FlowCase 'PRE_REBOOT_RC_FAIL' @{MOCK_REBOOT_AT='1';MOCK_REBOOT_STATE='NO';MOCK_REBOOT_RC='1'} '0/0/0/UNKNOWN/1'
    FlowCase 'SCAN_RC_FAIL' @{MOCK_SCAN_RC='1';MOCK_SCAN='HEALTHY'} '1/0/0/UNKNOWN/1'
    FlowCase 'SCAN_RESTART' @{MOCK_SCAN_RESTART='YES'} '1/0/0/UNKNOWN/1'
    FlowCase 'SCAN_REBOOT' @{MOCK_REBOOT_AT='2'} '1/0/0/UNKNOWN/2'
    FlowCase 'NONREPAIRABLE' @{MOCK_SCAN='NONREPAIRABLE'} '1/0/0/UNKNOWN/2'
    FlowCase 'REPAIRABLE_OK' @{MOCK_SCAN='REPAIRABLE'} '2/1/1/CLEAN/5'
    FlowCase 'RESTORE_FAIL' @{MOCK_SCAN='REPAIRABLE';MOCK_REPAIR_RC='5'} '1/1/0/UNKNOWN/2'
    FlowCase 'RESTORE_3010' @{MOCK_SCAN='REPAIRABLE';MOCK_REPAIR_RC='3010'} '1/1/0/UNKNOWN/2'
    FlowCase 'POST_REBOOT' @{MOCK_SCAN='REPAIRABLE';MOCK_REBOOT_AT='3'} '1/1/0/UNKNOWN/3'
    FlowCase 'POST_SCAN_FAIL' @{MOCK_SCAN='REPAIRABLE';MOCK_POST_RC='1'} '2/1/0/UNKNOWN/3'
    FlowCase 'POST_NOT_HEALTHY' @{MOCK_SCAN='REPAIRABLE';MOCK_POST='REPAIRABLE'} '2/1/0/UNKNOWN/3'
    FlowCase 'POST_SCAN_RESTART' @{MOCK_SCAN='REPAIRABLE';MOCK_POST_RESTART='YES'} '2/1/0/UNKNOWN/3'
    FlowCase 'POST_FINAL_REBOOT' @{MOCK_SCAN='REPAIRABLE';MOCK_REBOOT_AT='4'} '2/1/0/UNKNOWN/4'
    FlowCase 'SFC_PRE_REBOOT' @{MOCK_REBOOT_AT='3'} '1/0/0/UNKNOWN/3'
    FlowCase 'SFC_REPAIRED' @{MOCK_SFC='REPAIRED'} '1/0/1/REPAIRED/3'
    FlowCase 'SFC_UNREPAIRED' @{MOCK_SFC='UNREPAIRED';MOCK_SFC_RC='1'} '1/0/1/UNREPAIRED/3'
}
try {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Avvia normalmente, non come amministratore.' }
    $base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $parent=Get-Item -LiteralPath $base -Force
    while ($null -ne $parent) { if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Percorso temporaneo reindirizzato: test rifiutato' }; $parent=$parent.Parent }
    $script:work=[IO.Path]::Combine($base,('WURA_RC15_dev2_1_DISM_'+[Guid]::NewGuid().ToString('N')))
    if ([IO.Directory]::Exists($script:work) -or [IO.File]::Exists($script:work)) { throw 'Cartella gia esistente' }
    [void][IO.Directory]::CreateDirectory($script:work)
    $reportName=if($env:WURA_TEST_ALL -eq 'YES'){'WURA_Standalone_RC15_1_Results.txt'}else{'WURA_Standalone_RC15_1_DISM_Results.txt'}
    $script:report=[IO.Path]::Combine($script:work,$reportName)
    $script:cmd=[IO.Path]::Combine($env:SystemRoot,'System32\cmd.exe')
    $script:psExe=[IO.Path]::Combine($PSHOME,'powershell.exe')
    foreach($exe in @($script:cmd,$script:psExe)) { if (-not [IO.File]::Exists($exe)) { throw ('Runtime assente: '+$exe) } }
    Log 'WURA Standalone-RC15.2-dev4 - Collaudo nativo del protocollo DISM con fixture sintetiche'
    Log ('Windows='+[Environment]::OSVersion.Version+' PowerShell='+$PSVersionTable.PSVersion+' ProcessBits='+([IntPtr]::Size*8))
    Log ('BAT_SHA256='+(HashBytes ([IO.File]::ReadAllBytes($env:WURA_TEST_SELF))))
    $source=[IO.File]::ReadAllText($env:WURA_TEST_SELF,[Text.Encoding]::ASCII)
    $script:sourceText=$source
    $wm=[regex]::Match($source,'(?ms)^:WURA_WORKSPACE_PAYLOAD\r\n(.*?)(?=^:WURA_PS_PAYLOAD\r\n)')
    if(-not $wm.Success -or (HashBytes ([Text.Encoding]::ASCII.GetBytes($wm.Groups[1].Value))) -ne '9d9951634bb25fda2e821290c65a0a6fbdb28867054613ce978c6a1cd2ca071b'){throw 'Workspace payload checksum'}
    $wt=$null;$we=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($wm.Groups[1].Value,[ref]$wt,[ref]$we)
    if($we.Count){throw ('Workspace payload syntax: '+$we[0].Message)}
    # Syntax-check the new privileged helpers without executing them.
    foreach($n in @('InitSecureWorkspace','WriteMutationIntent','ReleaseWorkspace')) {
        $section=Section $n
        $m=[regex]::Match($section,'(?m)-Command "([^"]+)"\r?$')
        if(-not $m.Success){throw ('Helper command missing: '+$n)}
        $tk=$null; $er=$null
        [void][System.Management.Automation.Language.Parser]::ParseInput($m.Groups[1].Value,[ref]$tk,[ref]$er)
        if($er.Count -ne 0){throw ('Sintassi '+$n+': '+$er[0].Message)}
    }
    $match=[regex]::Match($source,'(?ms)^:ParseComponentHealthResult\r\n.*?(?=^:MakeTimestamp\r\n)')
    if (-not $match.Success) { throw 'Routine del parser non trovata' }
    $parser=[Text.Encoding]::ASCII.GetBytes($match.Value)
    if ((HashBytes $parser) -ne '747e4e573e2f2e6353e6f86ab3b42b13bd308bed4d1bbd37154d4c82dfb8a8a0') { throw 'Checksum routine non corrispondente' }
    $commandLine=[regex]::Match($match.Value,'(?m)-Command "([^"]+)" >nul 2>&1\r?$')
    if (-not $commandLine.Success) { throw 'Comando parser assente' }
    $tokens=$null; $errors=$null
    [void][System.Management.Automation.Language.Parser]::ParseInput($commandLine.Groups[1].Value,[ref]$tokens,[ref]$errors)
    if ($errors.Count -ne 0) { throw ('Sintassi parser non valida: '+$errors[0].Message) }
    $prefix=@'
@echo off
setlocal EnableExtensions EnableDelayedExpansion
call :ParseComponentHealthResult
set "TEST_RC=!ERRORLEVEL!"
echo RC=!TEST_RC!
echo HEALTH=!COMP_HEALTH!
echo RESTART=!COMP_RESTART_NEEDED!
exit /b !TEST_RC!
'@
    $script:cmdBytes=[Text.Encoding]::ASCII.GetBytes(($prefix -replace '\r?\n',"`r`n")+"`r`n"+[Text.Encoding]::ASCII.GetString($parser))
    CmdCase 'HEALTHY' "HEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n" 0 0 'HEALTHY' 'NO'
    CmdCase 'REPAIRABLE' "HEALTH=Repairable`r`nRESTART_NEEDED=NO`r`n" 0 0 'REPAIRABLE' 'NO'
    CmdCase 'NONREPAIRABLE' "HEALTH=NonRepairable`r`nRESTART_NEEDED=NO`r`n" 0 0 'NONREPAIRABLE' 'NO'
    CmdCase 'RESTART_YES' "HEALTH=Healthy`r`nRESTART_NEEDED=YES`r`n" 0 0 'HEALTHY' 'YES'
    CmdCase 'ERROR_RC_HEALTHY' "HEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n" 1 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'ERROR_RC_REPAIRABLE' "HEALTH=Repairable`r`nRESTART_NEEDED=NO`r`n" 2 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'MISSING_FILE' '' 0 1 'UNKNOWN' 'UNKNOWN' $true
    CmdCase 'MISSING_HEALTH' "RESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'MISSING_RESTART' "HEALTH=Healthy`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'UNKNOWN_HEALTH' "HEALTH=Unknown`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'INVALID_HEALTH' "HEALTH=Broken`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'UNKNOWN_RESTART' "HEALTH=Healthy`r`nRESTART_NEEDED=UNKNOWN`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'INVALID_RESTART' "HEALTH=Healthy`r`nRESTART_NEEDED=WAIT`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'EMPTY_FILE' '' 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'DUPLICATE_HEALTH' "HEALTH=NonRepairable`r`nHEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'DUPLICATE_RESTART' "HEALTH=Healthy`r`nRESTART_NEEDED=YES`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'UNKNOWN_EXTRA' "HEALTH=Healthy`r`nRESTART_NEEDED=NO`r`nUNEXPECTED=1`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'REPAIRABLE_RESTART_YES' "HEALTH=Repairable`r`nRESTART_NEEDED=YES`r`n" 0 0 'REPAIRABLE' 'YES'
    CmdCase 'NONREPAIRABLE_RESTART_YES' "HEALTH=NonRepairable`r`nRESTART_NEEDED=YES`r`n" 0 0 'NONREPAIRABLE' 'YES'
    CmdCase 'DUPLICATE_IDENTICAL' "HEALTH=Healthy`r`nHEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'BLANK_LINE' "HEALTH=Healthy`r`n`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'TRAILING_BLANK' "HEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'DOUBLE_EQUALS' "HEALTH==Healthy`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'MISSING_FINAL_NEWLINE' "HEALTH=Healthy`r`nRESTART_NEEDED=NO" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'REVERSED' "RESTART_NEEDED=NO`r`nHEALTH=Healthy`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'LF_ONLY' "HEALTH=Healthy`nRESTART_NEEDED=NO`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'LOWERCASE_KEY' "health=Healthy`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'TRAILING_SPACE' "HEALTH=Healthy `r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'COMMENT_LINE' ";comment`r`nHEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'SHELL_TEXT' "HEALTH=Healthy&echo INJECT`r`nRESTART_NEEDED=NO`r`n" 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'NUL_BYTE' ("HEALTH=Healthy"+[char]0+"`r`nRESTART_NEEDED=NO`r`n") 0 1 'UNKNOWN' 'UNKNOWN'
    CmdCase 'OVERSIZE' ("HEALTH=Healthy`r`nRESTART_NEEDED=NO`r`n"+('X'*129)) 0 1 'UNKNOWN' 'UNKNOWN'
    if($env:WURA_TEST_ALL -eq 'YES'){TestResetCases;TestFlowCases}
    Log ('TOTAL='+$script:total+' PASS='+($script:total-$script:failed)+' FAIL='+$script:failed)
    Log 'Nessun DISM, SFC, reset o modifica di servizi reali. Solo fixture temporanee.'
    Write-Host ('Rapporto: '+$script:report)
    if ($script:total -ne $(if($env:WURA_TEST_ALL -eq 'YES'){74}else{32})) { throw 'Numero casi eseguiti inatteso' }
    if ($script:failed -gt 0) { exit 1 }
    exit 0
} catch {
    $message='[ERRORE VALIDATORE] '+$_.Exception.Message+' | '+$_.InvocationInfo.PositionMessage
    try { Log $message } catch { Write-Host $message }
    if ($null -ne $script:report) { Write-Host ('Rapporto parziale: '+$script:report) }
    exit 2
}
