param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -cne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
$s=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path,[Text.Encoding]::ASCII)
$m=[regex]::Match($s,"(?ms)\`$script:ScmSource=@'\r\n(.*?)\r\n'@")
if(-not $m.Success){throw 'Native SCM source not found'}
Add-Type -TypeDefinition $m.Groups[1].Value -Language CSharp -ErrorAction Stop
$pass=0;$fail=0
function Case([string]$Name,[scriptblock]$Body){try{&$Body;$script:pass++;"PASS $Name"}catch{$script:fail++;"FAIL $Name | $($_.Exception.Message)"}}
Case 'SCM_NATIVE_STRUCT_SIZE' {if([Runtime.InteropServices.Marshal]::SizeOf([type][WuraScm+Status]) -ne 36){throw 'Incorrect SCM struct size'}}
foreach($n in 'bits','wuauserv','cryptsvc'){
    Case ('SCM_NATIVE_QUERY_'+$n) {
        $r=[WuraScm]::Query($n);if($r.State -lt 1 -or $r.State -gt 7){throw 'Unknown native status'}
        if($r.State -eq 1 -and $r.Pid -ne 0){Write-Host 'PID not considered valid in STOPPED'}
        Write-Host ("State=$($r.State) PID=$($r.Pid) CP=$($r.CheckPoint) WH=$($r.WaitHint)")
    }
}
Case 'SCM_NATIVE_ALLOWLIST' { $refused=$false;try{$null=[WuraScm]::Query('RpcSs')}catch{if($_.Exception.GetBaseException() -is [ArgumentException]){$refused=$true}else{throw}};if(-not $refused){throw 'Unexpected service accepted'} }
"TOTAL=$pass PASS=$pass FAIL=$fail"
if($fail){exit 1};exit 0
