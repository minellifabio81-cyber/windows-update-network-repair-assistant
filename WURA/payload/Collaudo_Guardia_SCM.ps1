param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$old=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Collaudo_Guardia_Produzione.ps1'))
$cut=$old.IndexOf("`nCase CONS_ALLOW_CRYPT_RUNNING")
if($cut -lt 0){throw 'Guard fixture boundary'}
$labRoot=$PSScriptRoot
. ([scriptblock]::Create($old.Substring(0,$cut).Replace('$PSScriptRoot','$labRoot'))) -Bat $Bat
$script:SingleProcessActive=$true
function Get-CimInstance {throw 'Native guard must not call CIM'}
function Get-SingleService([string]$Name){
    $script:Queries+= $Name
    if($script:Mode -eq 'SCM_ERROR'){throw 'fixture native SCM error'}
    [pscustomobject]@{State=$(if($script:Mode -eq 'CRYPT_RUNNING' -and $Name -eq 'cryptsvc'){4}else{1})}
}
function NativeCase([string]$Name,[string]$Mode,[string]$Scope,[bool]$Preflight,[bool]$Active,[string]$Expected,[int]$Queries){
    $script:Mode=$Mode;$script:Queries=@();$script:SingleProcessActive=$Active
    $env:WURA_CACHE_CLOCK=([DateTime]::UtcNow.Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())
    if($Mode -eq 'STALE'){$env:WURA_CACHE_CLOCK=(([DateTime]::UtcNow.AddMinutes(-6)).Ticks.ToString()+':'+[Diagnostics.Stopwatch]::GetTimestamp().ToString()+':'+[Diagnostics.Stopwatch]::Frequency.ToString())}
    $result='OK';try{Assert-ProductionGate $Scope $Preflight 6>$null}catch{$result=$_.Exception.Message}
    if($result -like $Expected -and $script:Queries.Count -eq $Queries){$script:pass++;"PASS $Name"}else{$script:fail++;"FAIL $Name expected=$Expected actual=$result queries=$($script:Queries.Count)"}
}
NativeCase NATIVE_ADV_CLEAR CLEAR ADV $false $true OK 3
NativeCase NATIVE_ADV_CRYPT_RUNNING CRYPT_RUNNING ADV $false $true '*cryptsvc*' 3
NativeCase NATIVE_ADV_PFRO PFRO ADV $false $true PFRO_PENDING 0
NativeCase NATIVE_ADV_PFRO_TYPE PFRO_TYPE ADV $false $true PFRO_INVALID 0
NativeCase NATIVE_ADV_REGISTRY_ERROR REG_ERROR ADV $false $true '*access denied*' 0
NativeCase NATIVE_ADV_CBS CBS ADV $false $true PENDING_SERVICING 0
NativeCase NATIVE_ADV_WU WU ADV $false $true PENDING_WU_SERVICES 0
NativeCase NATIVE_ADV_STALE STALE ADV $false $true WINDOW_EXPIRED 0
NativeCase NATIVE_ADV_QUERY_ERROR SCM_ERROR ADV $false $true '*SCM error*' 1
NativeCase NATIVE_PREFLIGHT_CLEAR CRYPT_RUNNING ADV $true $true OK 0
NativeCase NATIVE_PREFLIGHT_PFRO PFRO ADV $true $true PFRO_PENDING 0
NativeCase NATIVE_PREFLIGHT_SCOPE CLEAR CONS $true $true '*scope*' 0
NativeCase NATIVE_PREFLIGHT_INACTIVE CLEAR ADV $true $false '*scope*' 0
"TOTAL=$script:pass PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1};exit 0
