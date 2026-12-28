$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Integration/BoundedReadProvider.psm1') -Force
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Run-WindowsReadOnlyChecks.ps1'),[ref]$null,[ref]$null)
$fn=@($ast.FindAll({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in @('Run-Check','Get-NativeCheckStatus')},$true))
if($fn.Count -ne 2){throw 'Missing exact runner functions'}
foreach($def in $fn){Set-Item ('Function:'+$def.Name) ([scriptblock]::Create('param('+ (($def.Parameters | ForEach-Object {$_.Extent.Text}) -join ',') +')'+[Environment]::NewLine+$def.Body.Extent.Text.Trim().Substring(1,$def.Body.Extent.Text.Trim().Length-2)))}
function Record($Name,$Status,$Data){$script:result=[pscustomobject]@{Name=$Name;Status=$Status;Data=$Data}}
$p=0;$f=0
function Check($name,$ok){if($ok){$script:p++;"PASS $name"}else{$script:f++;"FAIL $name";$script:result | ConvertTo-Json -Depth 8}}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('nra-test-'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($dir)
try{
 $fixture=Join-Path $dir 'fixture.ps1'
 [IO.File]::WriteAllText($fixture,@'
param([ValidateSet('Simulation','EncodingTest','Diagnosis')][string]$Mode='Simulation',[switch]$ExecuteLab)
if($ExecuteLab){Write-Host 'DENIED';exit 2}
Write-Host ('MODE='+$Mode)
if($Mode -eq 'Diagnosis'){exit 2};exit 0
'@)
 foreach($mode in @('Simulation','EncodingTest','Diagnosis')){
  Run-Check $mode $fixture $mode 15 @(0,2) ('MODE='+$mode)
  Check ($mode+'_binding_and_marker') ($script:result.Status -eq $(if($mode -ceq 'Diagnosis'){'REVIEW_REQUIRED'}else{'PASS'}))
 }
 Run-Check 'switch' $fixture 'ExecuteLab' 15 @(2) 'DENIED';Check 'switch_binding' ($script:result.Status -eq 'PASS')
 Run-Check 'wrong_rc' $fixture 'ExecuteLab' 15 @(0) 'DENIED';Check 'wrong_rc_rejected' ($script:result.Status -eq 'FAIL')
 Run-Check 'wrong_marker' $fixture 'Simulation' 15 @(0) 'ABSENT';Check 'wrong_marker_rejected' ($script:result.Status -eq 'FAIL')
 Run-Check 'bad_invocation' $fixture 'Unknown' 15 @(0) '*';Check 'unknown_invocation_rejected' ($script:result.Status -eq 'FAIL')
 [IO.File]::WriteAllText($fixture,"Write-Host 'before failure';throw 'fixture error'")
 Run-Check 'exception' $fixture 'None' 15 @(0,999) '*'
 Check 'exception_preserved' ($script:result.Status -eq 'FAIL' -and $script:result.Data.Failure.Message -eq 'fixture error' -and 'before failure' -in $script:result.Data.Lines)
 [IO.File]::WriteAllText($fixture,"param([string]`$Mode);Write-Host 'marker';exit 0")
 Run-Check 'inconsistent_live' $fixture 'Diagnosis' 15 @(0,2) 'marker';Check 'live_missing_healthy_marker' ($script:result.Status -eq 'FAIL')
 [IO.File]::WriteAllText($fixture,"param([string]`$Mode);Write-Host 'RETE OPERATIVA nei controlli eseguiti. Nessun intervento consigliato.';exit 0")
 Run-Check 'healthy_live' $fixture 'Diagnosis' 15 @(0,2) 'RETE OPERATIVA*';Check 'live_healthy' ($script:result.Status -eq 'PASS')
 $n=[pscustomobject]@{Operation='WINSOCK_DUMP';Status='NATIVE_EMPTY_DUMP';ExitCode=0;StderrBytes=0;StdoutBytes=2;ContentPresent=$false;RepairCertified=$false;UnlockAuthorized=$false;RetryAuthorized=$false;BackupCertified=$false}
 Check 'native_empty_is_review' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'REVIEW_REQUIRED')
 Check 'wrong_operation' ((Get-NativeCheckStatus WINSOCK_CATALOG $n) -ceq 'FAIL')
 $n.BackupCertified=$true;Check 'backup_claim_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL');$n.BackupCertified=$false
 $n.UnlockAuthorized='false';Check 'string_flag_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL');$n.UnlockAuthorized=$false
 $n.ExitCode=1;Check 'nonzero_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL');$n.ExitCode=0
 $n.StderrBytes=1;Check 'stderr_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL');$n.StderrBytes=0
 $n.Status='OBSERVED_READ_ONLY';Check 'false_positive_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL')
 $n.ContentPresent=$true;Check 'nonempty_read_pass' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'PASS')
 $n.StdoutBytes=0;Check 'inconsistent_count_rejected' ((Get-NativeCheckStatus WINSOCK_DUMP $n) -ceq 'FAIL')
 Run-Check 'DeploymentFixtures' (Join-Path $PSScriptRoot 'Test-VerifiedDeployment.ps1') 'None' 180 @(0) 'TOTAL=39 PASS=39 FAIL=0'
 Check 'deployment_nested_runner_contract' ($script:result.Status -ceq 'PASS' -and $script:result.Data.RC -eq 0 -and $null -eq $script:result.Data.Failure)
 Run-Check 'CumulativeRunnerFixtures' (Join-Path $PSScriptRoot 'Test-CumulativeLab.ps1') 'None' 90 @(0) 'TOTAL=16 PASS=16 FAIL=0'
 Check 'cumulative_nested_runner_contract' ($script:result.Status -ceq 'PASS' -and $script:result.Data.RC -eq 0 -and $null -eq $script:result.Data.Failure)
}finally{[IO.Directory]::Delete($dir,$true)}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
