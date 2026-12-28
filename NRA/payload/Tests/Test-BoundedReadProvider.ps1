$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Integration/BoundedReadProvider.psm1') -Force
$p=0;$f=0
function Check($name,$ok){if($ok){$script:p++;"PASS $name"}else{$script:f++;"FAIL $name"}}
function Fails([scriptblock]$block,[string]$reason,[int]$seconds=10){
 $clock=[Diagnostics.Stopwatch]::StartNew()
 try{$null=Invoke-BoundedReadProvider -Block $block -Timeout $seconds;Write-Host ('DETAIL expected='+$reason+' actual=SUCCESS elapsed_ms='+$clock.ElapsedMilliseconds);return $false}
 catch{$actual=$_.Exception.Message;if($actual -notlike $reason){Write-Host ('DETAIL expected='+$reason+' actual='+$actual+' elapsed_ms='+$clock.ElapsedMilliseconds)};return $actual -like $reason}
}
$r=Invoke-BoundedReadProvider -Block {[pscustomobject]@{A=$true;B=@(1);C=@();D='2026-01-01T10:00:00Z';E=$null}} -Timeout 10
Check 'bool' ($r.A -is [bool] -and $r.A)
Check 'singleton_array' ($r.B -is [array] -and $r.B.Count -eq 1 -and $r.B[0] -eq 1)
Check 'empty_array' ($r.C -is [array] -and $r.C.Count -eq 0)
Check 'timestamp_string' ($r.D -is [string] -and $r.D -ceq '2026-01-01T10:00:00Z')
Check 'null_field' ($null -eq $r.E)
$arg='a; $x = 1 & "quoted" '+[char]0x20ac+[char]0x03a9
$r=Invoke-BoundedReadProvider -Block {param($x) [pscustomobject]@{Value=$x}} -Arguments @($arg) -Timeout 10
Check 'argument_data_only' ($r.Value -ceq $arg)
Check 'no_result' (Fails {} 'READ_PROVIDER_FAILED_RC_*')
Check 'null_result' (Fails {$null} 'READ_PROVIDER_FAILED_RC_*')
Check 'multiple_result' (Fails {1;2} 'READ_PROVIDER_FAILED_RC_*')
Check 'array_result' (Fails { ,@(1,2) } 'READ_PROVIDER_FAILED_RC_*')
Check 'throw' (Fails {throw 'fixture'} 'READ_PROVIDER_FAILED_RC_*')
Check 'nonterminating_error' (Fails {Write-Error 'fixture';1} 'READ_PROVIDER_FAILED_RC_*')
Check 'bad_exit' (Fails {exit 17} 'READ_PROVIDER_FAILED_RC_17')
Check 'early_exit' (Fails {exit 0} 'READ_PROVIDER_INVALID_OUTPUT')
Check 'stray_stdout' (Fails {[Console]::WriteLine('junk');1} 'READ_PROVIDER_INVALID_OUTPUT')
Check 'stray_stderr' (Fails {[Console]::Error.WriteLine('junk');1} 'READ_PROVIDER_STDERR')
$clock=[Diagnostics.Stopwatch]::StartNew();$ok=Fails {Start-Sleep -Seconds 30;1} 'READ_PROVIDER_TIMEOUT' 1
Check 'timeout_blocks' $ok
Check 'timeout_bounded' ($clock.Elapsed.TotalSeconds -lt 6)
# Independently report transport failures rather than skip subsequent cases.
function Transport([string]$Name,[scriptblock]$Block,[object[]]$Arguments,[scriptblock]$Validate){
 Write-Host ('BEGIN '+$Name+' (45s budget)');$clock=[Diagnostics.Stopwatch]::StartNew();$ok=$false
 try{$result=Invoke-BoundedReadProvider -Block $Block -Arguments $Arguments -Timeout 45;$ok=[bool](& $Validate $result)}catch{Write-Host ('DETAIL '+$Name+' '+$_.Exception.Message)}
 Write-Host ('DETAIL '+$Name+' elapsed_ms='+$clock.ElapsedMilliseconds);Check $Name $ok
}
$fixture=Join-Path $PSScriptRoot 'fixture.json'
Transport 'inventory_transport' {param($p) Get-Content -LiteralPath $p -Raw} @($fixture) {param($v) $v -is [string] -and $v -ceq (Get-Content -LiteralPath $fixture -Raw)}
Transport 'inventory_dotnet_transport' {param($p) [IO.File]::ReadAllText($p)} @($fixture) {param($v) $v -is [string] -and $v -ceq [IO.File]::ReadAllText($fixture)}
Transport 'large_multibuffer_transport' {[pscustomobject]@{Value='abc'*65536}} @() {param($v) $v.Value -ceq ('abc'*65536)}
Transport 'decorated_string' {$s='text';Add-Member -InputObject $s -NotePropertyName Extra -NotePropertyValue ([pscustomobject]@{Nested='metadata'});$s} @() {param($v) $v -is [string] -and $v -ceq 'text'}
Transport 'empty_string' {''} @() {param($v) $v -is [string] -and $v.Length -eq 0}
Transport 'unicode_scalar' {"`r`n"+[char]0x20ac+[char]0x03a9+"`0"} @() {param($v) $v -ceq ("`r`n"+[char]0x20ac+[char]0x03a9+"`0")}
Transport 'large_scalar' {'abc'*65536} @() {param($v) $v -is [string] -and $v -ceq ('abc'*65536)}
Transport 'json_looking_scalar' {'{"a":1}'} @() {param($v) $v -is [string] -and $v -ceq '{"a":1}'}
Transport 'numeric_scalar' {42} @() {param($v) $v -isnot [string] -and $v -eq 42}
$tooLong='x'*30000;try{$null=Invoke-BoundedReadProvider -Block {param($x) $x} -Arguments @($tooLong) -Timeout 10;$ok=$false}catch{$ok=$_.Exception.Message -ceq 'READ_PROVIDER_REQUEST_TOO_LARGE'};Check 'oversized_request' $ok
# Preserve the original console case and add raw exact-boundary coverage.
# Longer fixture-only budget; timeout alone must never pass a byte-cap check.
Check 'stdout_cap' (Fails {[Console]::Write('x'*12001000);1} 'READ_PROVIDER_STDOUT_LIMIT' 60)
$rawWrite={param($length) $o=[Console]::OpenStandardOutput();$b=[Text.Encoding]::ASCII.GetBytes('x'*16384);while($length -gt 0){$n=[Math]::Min($length,$b.Length);$o.Write($b,0,$n);$length-=$n};$o.Flush();exit 0}
function RawBoundary([string]$name,[int]$length,[string]$expected){
 $clock=[Diagnostics.Stopwatch]::StartNew();$actual='SUCCESS'
 try{$null=Invoke-BoundedReadProvider -Block $rawWrite -Arguments @($length) -Timeout 60}catch{$actual=$_.Exception.Message}
 Write-Host ('DETAIL '+$name+' expected='+$expected+' actual='+$actual+' elapsed_ms='+$clock.ElapsedMilliseconds)
 Check $name ($actual -ceq $expected)
}
RawBoundary 'stdout_exact_cap' 12000000 'READ_PROVIDER_INVALID_OUTPUT'
RawBoundary 'stdout_cap_plus_one' 12000001 'READ_PROVIDER_STDOUT_LIMIT'
Check 'stderr_cap' (Fails {[Console]::Error.Write('x'*70000);1} 'READ_PROVIDER_STDERR_LIMIT' 15)
Check 'simultaneous_pipes' (Fails {[Console]::Write('x'*100000);[Console]::Error.Write('y'*100000);1} 'READ_PROVIDER_STDERR_LIMIT' 15)
$clock=[Diagnostics.Stopwatch]::StartNew();$ok=Fails {while($true){[Console]::Write('x'*1024);Start-Sleep -Milliseconds 5}} 'READ_PROVIDER_TIMEOUT' 2
Check 'streaming_timeout' ($ok -and $clock.Elapsed.TotalSeconds -lt 7)
$r=Invoke-BoundedReadProvider -Block {[pscustomobject]@{Value='x'*100000}} -Timeout 15
Check 'large_valid_transport' ($r.Value.Length -eq 100000)
foreach($mode in @('Dns','Dhcp')){
 $src=Get-Content -Raw (Join-Path $PSScriptRoot ('../Integration/Invoke-Standalone'+$mode+'Lab.ps1'))
 Check ($mode+'_gate_before_import') ($src.IndexOf('DEV20_EXECUTION_DISABLED') -gt 0 -and $src.IndexOf('DEV20_EXECUTION_DISABLED') -lt $src.IndexOf('Import-Module (Join-Path $PSScriptRoot ''PackageIntegrity.psm1'')'))
 Check ($mode+'_bounded_profile') ($src -match 'Get-BoundedNetworkProfile')
}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
