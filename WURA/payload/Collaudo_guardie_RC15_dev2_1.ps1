# Non-elevated fixture tests. No real service or registry changes.
param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop'
$ProgressPreference = 'SilentlyContinue'
if($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5){throw 'Windows PowerShell 5.1 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Do not elevate'}
$source=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path,[Text.Encoding]::ASCII)
function CommandOf([string]$name){
    $s=[regex]::Match($source,'(?ms)^:'+([regex]::Escape($name))+'\r\n.*?(?=^:\w+\r\n)')
    $m=[regex]::Matches($s.Value,'(?m)-Command "([^"\r\n]*)"(?:[ >\r]|$)')
    if($m.Count -ne 1){throw ('Missing/ambiguous command: '+$name)}
    return $m[0].Groups[1].Value
}
$guard=CommandOf 'ConfirmStoppedSet'
$wait=CommandOf 'WaitServiceAdaptive'
$script:pass=0
$script:fail=0
function Fail([string]$n,[string]$detail){$script:fail++;Write-Output "FAIL $n | $detail"}
function Pass([string]$n){$script:pass++;Write-Output "PASS $n"}
# Test the exact pure clock decision embedded in the production guard via its AST.
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseInput($guard,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Guard syntax: '+$errors[0].Message)}
$functions=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'TestCacheWindow'},$true))
if($functions.Count -ne 1){throw 'Clock function missing'}
. ([ScriptBlock]::Create($functions[0].Extent.Text))
function Clock([string]$n,[long]$w,[long]$q,[long]$freq,[string]$want){
    $got=TestCacheWindow 10000000000 100000 1000 (10000000000+$w*10000000) (100000+$q*1000) $freq
    if($got -cne $want){Fail ('CLOCK_'+$n) "expected=$want actual=$got";return};Pass ('CLOCK_'+$n)
}
Clock 'normal' 20 20 1000 'FRESH'
Clock 'limit_below' 299 299 1000 'FRESH'
Clock 'limit_equal' 300 300 1000 'WINDOW_EXPIRED'
Clock 'wall_only' 301 3 1000 'WINDOW_EXPIRED'
Clock 'mono_only' 3 301 1000 'WINDOW_EXPIRED'
Clock 'wall_reversed' -1 1 1000 'CLOCK_REVERSED'
Clock 'mono_reversed' 1 -1 1000 'CLOCK_REVERSED'
Clock 'drift' 40 1 1000 'CLOCK_DIVERGENCE'
Clock 'frequency_change' 1 1 2000 'INVALID_CLOCK'
# Test the production PFRO parity expressions extracted verbatim.
$pfro=CommandOf 'GetRebootPending'
$layoutMatch=[regex]::Match($pfro,'(?<=elseif\()\(\$r\.Count -band 1\) -eq 0(?=\)\{''EVEN''\})')
$slotMatch=[regex]::Match($pfro,'(?<=\$role=if\()\(\$i -band 1\) -eq 0(?=\)\{''SOURCE_SLOT''\})')
if(-not $layoutMatch.Success -or -not $slotMatch.Success){throw 'PFRO parity expression missing'}
$layoutExpr=[ScriptBlock]::Create($layoutMatch.Value)
$slotExpr=[ScriptBlock]::Create($slotMatch.Value)
foreach($size in @(0,1,2,3)){
    $r=[int[]]::new($size)
    $want=$size -in @(0,2)
    if((& $layoutExpr) -eq $want){Pass ('PFRO_COUNT_'+$size)}else{Fail ('PFRO_COUNT_'+$size) 'parity mismatch'}
}
foreach($i in @(0,1,2,3)){
    $want=$i -in @(0,2)
    if((& $slotExpr) -eq $want){Pass ('PFRO_SLOT_'+$i)}else{Fail ('PFRO_SLOT_'+$i) 'parity mismatch'}
}
# Child process: exact embedded logic, mock only external observations and simulated clock.
function RunCase([string]$n,[string]$code,[int]$rc,[string]$marker,[hashtable]$vars){
    $tokens=$null;$errors=$null
    [void][System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$tokens,[ref]$errors)
    if($errors.Count){throw ('Fixture syntax '+$n+': '+$errors[0].Message)}
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=Join-Path $PSHOME 'powershell.exe'
    $si.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(('$ProgressPreference = ''SilentlyContinue'';'+"`n"+$code)))
    $si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    foreach($k in $vars.Keys){$si.EnvironmentVariables[$k]=[string]$vars[$k]}
    $proc=[Diagnostics.Process]::new();$proc.StartInfo=$si
    try{
        if(-not $proc.Start()){throw 'Child failed to start'}
        $ot=$proc.StandardOutput.ReadToEndAsync();$et=$proc.StandardError.ReadToEndAsync()
        if(-not $proc.WaitForExit(30000)){if(-not $proc.HasExited){$proc.Kill()};throw "Fixture timeout $n"}
        $proc.WaitForExit();$o=$ot.GetAwaiter().GetResult();$e=$et.GetAwaiter().GetResult()
        if($proc.ExitCode -ne $rc -or -not $o.Contains($marker) -or $e.Trim().Length -ne 0){throw "FAIL $n expected=$rc/$marker actual=$($proc.ExitCode) $o $e"}
        Pass $n
    }finally{$proc.Dispose()}
}
$waitMock=@'
$script:fakeTimer=[pscustomobject]@{ElapsedMilliseconds=[long]0}
$script:rows=@($env:WURA_TEST_ROWS -split ';')
$script:index=0
function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction){
    if($ClassName -ne 'Win32_Service'){throw 'unexpected fixture query'}
    if($script:index -ge $script:rows.Count){throw 'fixture exhausted'}
    $r=$script:rows[$script:index].Split(',');$script:index++
    $script:fakeTimer.ElapsedMilliseconds=[long]$r[0]
    if($r[1] -eq 'ERROR'){throw 'fixture query error'}
    [pscustomobject]@{State=$r[1];ProcessId=$(if($r[1] -eq 'Stopped'){0}else{123});CheckPoint=[long]$r[2];WaitHint=[long]$r[3]}
}
function Start-Sleep($Milliseconds){}
'@
if(([regex]::Matches($wait,[regex]::Escape('[Diagnostics.Stopwatch]::StartNew()'))).Count -ne 1){throw 'Wait clock isolation mismatch'}
$waitCode=$waitMock+"`n"+$wait.Replace('[Diagnostics.Stopwatch]::StartNew()','$script:fakeTimer')
function WaitCase([string]$n,[string]$rows,[string]$target,[int]$rc,[string]$result){
    try{RunCase ('WAIT_'+$n) $waitCode $rc ('Result='+$result) @{WAIT_SERVICE='cryptsvc';WAIT_TARGET=$target;WURA_TEST_ROWS=$rows}}catch{Fail ('WAIT_'+$n) $_.Exception.Message}
}
WaitCase 'stable' '100,Stopped,0,0;600,Stopped,0,0' 'Stopped' 0 'STABLE'
WaitCase 'opposite' '100,Running,0,0;5200,Running,0,0' 'Stopped' 4 'OPPOSITE_OR_UNEXPECTED_STATE'
WaitCase 'target_lost' '100,Stopped,0,0;600,Running,0,0' 'Stopped' 3 'TARGET_LOST'
WaitCase 'progress' '100,Stop Pending,1,10000;8000,Stop Pending,2,10000;15000,Stopped,0,0;15500,Stopped,0,0' 'Stopped' 0 'STABLE'
WaitCase 'stalled' '100,Stop Pending,2,0;10100,Stop Pending,2,0' 'Stopped' 2 'NO_PROGRESS'
WaitCase 'timeout' '100,Stop Pending,1,60000;50000,Stop Pending,2,60000;90000,Stop Pending,3,60000' 'Stopped' 2 'TIMEOUT'
WaitCase 'query_error' '100,ERROR,0,0' 'Stopped' 1 'QUERY_ERROR'
WaitCase 'start' '100,Start Pending,1,1000;1000,Running,0,0;1500,Running,0,0' 'Running' 0 'STABLE'
# Guard mock: no real access to service manager or registry. Clock is real except explicit negative anchors.
$guardMock=@'
$env:WURA_CACHE_CLOCK=([DateTime]::UtcNow.Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())
if($env:WURA_TEST_MODE -eq 'STALE'){$env:WURA_CACHE_CLOCK=(([DateTime]::UtcNow.AddMinutes(-6)).Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())}
if($env:WURA_TEST_MODE -eq 'BAD_CLOCK'){$env:WURA_CACHE_CLOCK='invalid'}
function Test-Path($LiteralPath,$ErrorAction){
    if($env:WURA_TEST_MODE -eq 'CBS' -and $LiteralPath.EndsWith('\RebootPending')){return $true}
    if($env:WURA_TEST_MODE -eq 'WU' -and $LiteralPath.EndsWith('\Services\Pending')){return $true}
    return $false
}
function Get-ChildItem($LiteralPath,$ErrorAction){if($env:WURA_TEST_MODE -eq 'WU'){[pscustomobject]@{Name='fixture'}}}
function Get-Item($LiteralPath,$ErrorAction){
    if($LiteralPath -cne 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'){throw 'unexpected registry fixture path'}
    if($env:WURA_TEST_MODE -eq 'REG_ERROR'){throw 'fixture access denied'}
    $k=[pscustomobject]@{}
    $k | Add-Member ScriptMethod GetValueNames {if($env:WURA_TEST_MODE -in @('PFRO','PFRO_TYPE')){return ,@('PendingFileRenameOperations')}else{return ,@()}}
    $k | Add-Member ScriptMethod GetValueKind {param($n) if($env:WURA_TEST_MODE -eq 'PFRO_TYPE'){return [Microsoft.Win32.RegistryValueKind]::String};return [Microsoft.Win32.RegistryValueKind]::MultiString}
    $k | Add-Member ScriptMethod GetValue {param($n) return ,@('\??\C:\fixture.tmp','')}
    $k | Add-Member ScriptMethod Dispose {}
    return $k
}
function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction){
    if($ClassName -ne 'Win32_Service'){throw 'unexpected fixture query'}
    [pscustomobject]@{Name='bits';State='Stopped'}
    if($env:WURA_TEST_MODE -ne 'MISSING'){[pscustomobject]@{Name='wuauserv';State='Stopped'}}
    if($env:WURA_TEST_MODE -eq 'DUPLICATE'){[pscustomobject]@{Name='wuauserv';State='Stopped'}}
    [pscustomobject]@{Name='cryptsvc';State=$(if($env:WURA_TEST_MODE -eq 'CRYPT_RUNNING'){'Running'}else{'Stopped'})}
}
'@
$guardCode=$guardMock+"`n"+$guard
function Gate([string]$n,[string]$mode,[string]$scope,[int]$rc,[string]$marker){try{RunCase ('GATE_'+$n) $guardCode $rc $marker @{WURA_TEST_MODE=$mode;WURA_STOP_SET=$scope}}catch{Fail ('GATE_'+$n) $_.Exception.Message}}
Gate 'conservative' 'CRYPT_RUNNING' 'CONS' 0 'registry clear, clock fresh'
Gate 'advanced' 'CLEAR' 'ADV' 0 'registry clear, clock fresh'
Gate 'crypt_running' 'CRYPT_RUNNING' 'ADV' 1 'Not stopped: cryptsvc'
Gate 'pfro' 'PFRO' 'CONS' 1 'PFRO_PENDING'
Gate 'pfro_type' 'PFRO_TYPE' 'ADV' 1 'PFRO_INVALID'
Gate 'registry_failure' 'REG_ERROR' 'ADV' 1 'fixture access denied'
Gate 'cbs_pending' 'CBS' 'ADV' 1 'PENDING_SERVICING'
Gate 'wu_pending' 'WU' 'CONS' 1 'PENDING_WU_SERVICES'
Gate 'missing_service' 'MISSING' 'ADV' 1 'Not stopped: wuauserv'
Gate 'duplicate_service' 'DUPLICATE' 'ADV' 1 'Not stopped: wuauserv'
Gate 'scope' 'CLEAR' 'INVALID' 1 'Invalid scope'
Gate 'stale' 'STALE' 'CONS' 1 'WINDOW_EXPIRED'
Gate 'bad_clock' 'BAD_CLOCK' 'ADV' 1 'Clock anchor missing or invalid'
# Run the exact pure fallback classifier through CMD, never the main script.
$cls=[regex]::Match($source,'(?ms)^:ClassifyAdvancedStopFailure\r\n.*?(?=^:\w+\r\n)').Value
if(-not $cls -or $cls -match '(?im)^\s*(sc(?:\.exe)?|net(?:\.exe)?|ren|move|del|rd|dism|sfc|powershell|call|goto)\s'){throw 'Fallback fixture isolation mismatch'}
$work=Join-Path ([IO.Path]::GetTempPath()) ('WURA_RC15_dev2_1_Guard_'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$prefix=@'
@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "ERRORLEVEL="
call :ClassifyAdvancedStopFailure
echo RESULT=!RESET_STATUS!/!ADV_FALLBACK!
exit /b 0
'@
[IO.File]::WriteAllText((Join-Path $work 'test.bat'),(($prefix -replace '\r?\n',"`r`n")+"`r`n"+$cls),[Text.Encoding]::ASCII)
function Fallback([string]$n,[string]$svc,[string]$waitRc,[string]$requestRc,[string]$restoreRc,[string]$recovery,[string]$want){
    $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=Join-Path $env:SystemRoot 'System32\cmd.exe';$si.Arguments='/d /v:off /c test.bat';$si.WorkingDirectory=$work;$si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    $vars=@{ADV_STOP_FAILED_SERVICE=$svc;ADV_STOP_FAILURE_RC=$waitRc;ADV_STOP_REQUEST_RC=$requestRc;ADV_STOP_RESTORE_RC=$restoreRc;WURA_RECOVERY_REQUIRED=$recovery}
    foreach($k in $vars.Keys){$si.EnvironmentVariables[$k]=$vars[$k]}
    $p=[Diagnostics.Process]::new();$p.StartInfo=$si
    try{if(-not $p.Start()){throw 'CMD fixture start failed'};$ot=$p.StandardOutput.ReadToEndAsync();$et=$p.StandardError.ReadToEndAsync();if(-not $p.WaitForExit(30000)){if(-not $p.HasExited){$p.Kill()};throw 'CMD fixture timeout'};$p.WaitForExit();$o=$ot.GetAwaiter().GetResult().Trim();$e=$et.GetAwaiter().GetResult();if($p.ExitCode -ne 0 -or $o -cne ('RESULT='+$want) -or $e.Trim().Length -ne 0){throw "FAIL fallback $n $o $e"};Pass ('FALLBACK_'+$n)}catch{Fail ('FALLBACK_'+$n) $_.Exception.Message}finally{$p.Dispose()}
}
Fallback 'opposite' 'cryptsvc' '4' '0' '0' 'NO' 'BLOCKED/YES'
Fallback 'lost' 'cryptsvc' '3' '0' '0' 'NO' 'BLOCKED/YES'
Fallback 'timeout' 'cryptsvc' '2' '0' '0' 'NO' 'FAILED/NO'
Fallback 'query_error' 'cryptsvc' '1' '0' '0' 'NO' 'FAILED/NO'
Fallback 'stop_request_failed' 'cryptsvc' '4' '5' '0' 'NO' 'FAILED/NO'
Fallback 'other_service' 'bits' '4' '0' '0' 'NO' 'FAILED/NO'
Fallback 'restore_failed' 'cryptsvc' '4' '0' '1' 'NO' 'PARTIAL/NO'
Fallback 'recovery_required' 'cryptsvc' '4' '0' '0' 'YES' 'INDETERMINATE/NO'
$total=$script:pass+$script:fail
Write-Output "TOTAL=$total PASS=$script:pass FAIL=$script:fail"
if($script:fail -gt 0){exit 1}
exit 0
