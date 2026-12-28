param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$s=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path,[Text.Encoding]::ASCII)
$a="`r`n:WURA_CACHE_PAYLOAD`r`n";$b="`r`n:WURA_CACHE_PAYLOAD_END`r`n";$i=$s.IndexOf($a);$j=$s.IndexOf($b)
if($i -lt 0 -or $j -le $i){throw 'Payload markers'}
$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($s.Substring($i+$a.Length,$j-$i-$a.Length+2),[ref]$t,[ref]$e)
if($e.Count){throw 'Payload syntax'}
$guard=@($ast.EndBlock.Statements|Where-Object{$_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Assert-ProductionGate'})
if($guard.Count -ne 1){throw 'Production guard missing'}
. ([ScriptBlock]::Create($guard[0].Extent.Text))
# No actual registry or SCM calls. Exact production guard, external observations mocked.
function Test-Path($LiteralPath,$ErrorAction){
    if($script:Mode -eq 'CBS' -and $LiteralPath.EndsWith('\RebootPending')){return $true}
    if($script:Mode -eq 'WU' -and $LiteralPath.EndsWith('\Services\Pending')){return $true}
    return $false
}
function Get-ChildItem($LiteralPath,$ErrorAction){if($script:Mode -eq 'WU'){[pscustomobject]@{Name='fixture'}}}
function Get-Item($LiteralPath,$ErrorAction){
    if($LiteralPath -cne 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'){throw 'unexpected registry fixture path'}
    if($script:Mode -eq 'REG_ERROR'){throw 'fixture access denied'}
    $k=[pscustomobject]@{}
    $k|Add-Member ScriptMethod GetValueNames {if($script:Mode -in @('PFRO','PFRO_TYPE')){return ,@('PendingFileRenameOperations')}else{return ,@()}}
    $k|Add-Member ScriptMethod GetValueKind {param($n) if($script:Mode -eq 'PFRO_TYPE'){return [Microsoft.Win32.RegistryValueKind]::String};return [Microsoft.Win32.RegistryValueKind]::MultiString}
    $k|Add-Member ScriptMethod GetValue {param($n) return ,@('\??\C:\fixture.tmp','')}
    $k|Add-Member ScriptMethod Dispose {}
    return $k
}
function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction){
    if($ClassName -ne 'Win32_Service'){throw 'unexpected fixture query'}
    if($script:Mode -eq 'SCM_ERROR'){throw 'fixture SCM error'}
    [pscustomobject]@{Name='bits';State='Stopped'}
    if($script:Mode -ne 'MISSING'){[pscustomobject]@{Name='wuauserv';State='Stopped'}}
    if($script:Mode -eq 'DUPLICATE'){[pscustomobject]@{Name='wuauserv';State='Stopped'}}
    [pscustomobject]@{Name='cryptsvc';State=$(if($script:Mode -eq 'CRYPT_RUNNING'){'Running'}else{'Stopped'})}
}
$script:pass=0;$script:fail=0
function Case([string]$Name,[string]$Mode,[string]$Scope,[string]$Expected){
    $script:Mode=$Mode
    $env:WURA_CACHE_CLOCK=([DateTime]::UtcNow.Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())
    if($Mode -eq 'STALE'){$env:WURA_CACHE_CLOCK=(([DateTime]::UtcNow.AddMinutes(-6)).Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())}
    if($Mode -eq 'BAD_CLOCK'){$env:WURA_CACHE_CLOCK='invalid'}
    $result='OK';try{Assert-ProductionGate $Scope 6>$null}catch{$result=$_.Exception.Message}
    if($result -like $Expected){$script:pass++;"PASS $Name"}else{$script:fail++;"FAIL $Name expected=$Expected actual=$result"}
}
Case CONS_ALLOW_CRYPT_RUNNING CRYPT_RUNNING CONS OK
Case ADV_ALL_STOPPED CLEAR ADV OK
Case ADV_BLOCK_CRYPT_RUNNING CRYPT_RUNNING ADV '*cryptsvc*'
Case PFRO_BLOCK PFRO CONS PFRO_PENDING
Case PFRO_TYPE_BLOCK PFRO_TYPE ADV PFRO_INVALID
Case REG_ERROR_BLOCK REG_ERROR ADV '*access denied*'
Case CBS_PENDING_BLOCK CBS CONS PENDING_SERVICING
Case WU_PENDING_BLOCK WU ADV PENDING_WU_SERVICES
Case MISSING_SERVICE_BLOCK MISSING CONS '*wuauserv*'
Case DUPLICATE_SERVICE_BLOCK DUPLICATE ADV '*wuauserv*'
Case SCOPE_BLOCK CLEAR INVALID 'Invalid scope'
Case STALE_CLOCK_BLOCK STALE ADV WINDOW_EXPIRED
Case BAD_CLOCK_BLOCK BAD_CLOCK CONS '*Clock anchor*'
Case SCM_ERROR_BLOCK SCM_ERROR ADV '*SCM error*'
"TOTAL=$($script:pass+$script:fail) PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1}
