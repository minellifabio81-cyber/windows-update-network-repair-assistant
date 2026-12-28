# Pure validator tests of the exact cumulative runner, without UAC or system changes.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Start-WindowsCumulativeLab.ps1'),[ref]$null,[ref]$null)
foreach($name in @('Assert-NraFalseFlags','Assert-NraReadOnlyReport','Assert-NraDeploymentReport','Read-NraReportSnapshot')){
 $defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false));if($defs.Count -ne 1){throw 'Missing unique validator'};. ([scriptblock]::Create($defs[0].Extent.Text))
}
$script:p=0;$script:f=0
function Check($name,[scriptblock]$body){try{& $body;$script:p++;Write-Output ('PASS '+$name)}catch{$script:f++;Write-Output ('FAIL '+$name+' '+$_.Exception.Message)}}
function Denied([scriptblock]$body){$blocked=$false;try{& $body}catch{$blocked=$true};if(-not $blocked){throw 'Expected refusal'}}
function ReadFixture {
 $names=@('PlatformRead','Syntax','Manifest','ProviderFixtures','NativeCaptureFixtures','SessionGuardFixtures','ManifestFixtures','DeploymentFixtures','CumulativeRunnerFixtures','Simulation','Encoding','DnsExecutionDenied','DhcpExecutionDenied','WINSOCK_CATALOG','WINSOCK_DUMP','TCPIP_INTERFACE_DUMP','LiveDiagnosis')
 $markers=@{ProviderFixtures=39;NativeCaptureFixtures=44;SessionGuardFixtures=230;ManifestFixtures=24;DeploymentFixtures=39;CumulativeRunnerFixtures=16}
 $checks=@(foreach($name in $names){$d=$null;$status='PASS';if($markers.ContainsKey($name)){$n=$markers[$name];$d=[pscustomobject]@{RC=0;Failure=$null;Lines=@('TOTAL='+$n+' PASS='+$n+' FAIL=0')}};if($name -ceq 'Manifest'){$d=[pscustomobject]@{Status='PACKAGE_INTEGRITY_OK';VerifiedFiles=59}};if($name -ceq 'WINSOCK_DUMP'){$status='REVIEW_REQUIRED';$d=[pscustomobject]@{Status='NATIVE_EMPTY_DUMP';BackupCertified=$false;ContentPresent=$false;ExitCode=0;StderrBytes=0}};[pscustomobject]@{Name=$name;Status=$status;Data=$d}})
 [pscustomobject]@{Scope='WINDOWS_READ_ONLY_SMOKE';NativeRepairCertified=$false;UnlockAuthorized=$false;UacCertified=$false;AclCertified=$false;CmdLauncherCertified=$false;Platform=[pscustomobject]@{Manufacturer='VMware, Inc.';Model='VMware Virtual Platform';HypervisorPresent=$true};Total=17;Passed=16;Failed=0;ReviewRequired=1;Checks=$checks}
}
function DeployFixture {
 $names=@('PlatformAndElevation','AnchoredArchive','WrongAnchorDenied','ProtectedStageRoot','ProtectedSubdirectories','ProtectedPayloads','DuplicateFileDenied','AlteredDataDenied','UnexpectedAceDenied','ProtectedManifestImport','ClosureForeignRootDenied','ClosurePreparedDenied','ClosureHandleExclusion','JournalExplicitAcl','JournalUnexpectedAceDenied','ClosureCancelledArchived','ClosureStaleWriterDenied','HistoricalArchiveVerified','HistoricalCorruptArchiveDenied','HistoricalClaimVerified','HistoricalRepeatClosure','HistoricalSecondArchiveVerified','ClosureIntentDenied','ClosureArchiveCollisionDenied')
 [pscustomobject]@{Scope='ISOLATED_SYNTHETIC_PROTECTED_DEPLOYMENT';ExpectedZipSha256=('a'*64);ExpectedChecks=24;Executed=24;Passed=24;Failure=$null;NetworkMutationCommands=0;NativeRepairCertified=$false;UnlockAuthorized=$false;UacCertified=$false;SyntheticRoot=('C:\ProgramData\NRA.Deployment.Smoke.'+('0'*32));SyntheticClosureRoots=@(1..3|ForEach-Object{'C:\ProgramData\NRA.SessionClosure.Smoke.'+([string]$_*32)});Checks=@(foreach($n in $names){[pscustomobject]@{Name=$n;Status='PASS';Error=$null}})}
}
Check read_valid {Assert-NraReadOnlyReport (ReadFixture) 59}
Check read_all_pass {$r=ReadFixture;$r.Passed=17;$r.ReviewRequired=0;$c=$r.Checks|Where-Object Name -ceq 'WINSOCK_DUMP';$c.Status='PASS';$c.Data.Status='OBSERVED_READ_ONLY';$c.Data.ContentPresent=$true;Assert-NraReadOnlyReport $r 59}
Check read_false_pass {$r=ReadFixture;$r.Checks[-1].Status='FAIL';Denied {Assert-NraReadOnlyReport $r 59}}
Check read_duplicate {$r=ReadFixture;$r.Checks[0].Name=$r.Checks[1].Name;Denied {Assert-NraReadOnlyReport $r 59}}
Check read_wrong_review {$r=ReadFixture;$c=$r.Checks|Where-Object Name -ceq 'WINSOCK_DUMP';$c.Data.Status='NATIVE_READ_ERROR';Denied {Assert-NraReadOnlyReport $r 59}}
Check read_wrong_fixture {$r=ReadFixture;$c=$r.Checks|Where-Object Name -ceq 'SessionGuardFixtures';$c.Data.Lines=@('TOTAL=187 PASS=187 FAIL=0');Denied {Assert-NraReadOnlyReport $r 59}}
Check read_wrong_manifest {Denied {Assert-NraReadOnlyReport (ReadFixture) 58}}
Check read_bad_flag {$r=ReadFixture;$r.UnlockAuthorized=$true;Denied {Assert-NraReadOnlyReport $r 59}}
Check deploy_valid {Assert-NraDeploymentReport (DeployFixture) ('a'*64)}
Check deploy_bad_hash {Denied {Assert-NraDeploymentReport (DeployFixture) ('b'*64)}}
Check deploy_failure {$r=DeployFixture;$r.Checks[-1].Status='FAIL';Denied {Assert-NraDeploymentReport $r ('a'*64)}}
Check deploy_missing_check {$r=DeployFixture;$r.Checks=@($r.Checks|Select-Object -Skip 1);Denied {Assert-NraDeploymentReport $r ('a'*64)}}
Check deploy_mutation {$r=DeployFixture;$r.NetworkMutationCommands=1;Denied {Assert-NraDeploymentReport $r ('a'*64)}}
Check deploy_wrong_root {$r=DeployFixture;$r.SyntheticClosureRoots[0]='C:\ProgramData\Wrong';Denied {Assert-NraDeploymentReport $r ('a'*64)}}
Check deploy_duplicate_root {$r=DeployFixture;$r.SyntheticClosureRoots[1]=$r.SyntheticClosureRoots[0];Denied {Assert-NraDeploymentReport $r ('a'*64)}}
Check snapshot_hash {$p=Join-Path ([IO.Path]::GetTempPath()) ('NRA_ReportFixture_'+[guid]::NewGuid().ToString('N'));try{[IO.File]::WriteAllText($p,'{"Scope":"fixture"}',[Text.UTF8Encoding]::new($true));$s=Read-NraReportSnapshot $p;if($s.Hash -ine (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -or $s.Report.Scope -cne 'fixture'){throw 'Snapshot mismatch'}}finally{if([IO.File]::Exists($p)){[IO.File]::Delete($p)}}}
Write-Output ('TOTAL='+($script:p+$script:f)+' PASS='+$script:p+' FAIL='+$script:f);if($script:f){exit 1};exit 0
