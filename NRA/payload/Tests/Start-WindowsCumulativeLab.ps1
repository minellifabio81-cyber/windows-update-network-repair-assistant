# Single ordinary-user lab runner. No network mutation or operational unlock.
[CmdletBinding()]param(
 [Parameter(Mandatory)][string]$ZipPath,
 [Parameter(Mandatory)][string]$ExpectedZipSha256,
 [Parameter(Mandatory)][string]$ExpectedManifestSha256,
 [Parameter(Mandatory)][string]$ExpectedIntegritySha256,
 [Parameter(Mandatory)][string]$ExpectedLauncherSha256,
 [Parameter(Mandatory)][string]$ExpectedBootstrapSha256,
 [switch]$SnapshotConfirmed
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Assert-NraHash([string]$Path,[string]$Expected){
 if($Expected -cnotmatch '\A[0-9a-fA-F]{64}\z' -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Expected){throw ('SHA256 mismatch: '+$Path)}
}
function Assert-NraFalseFlags($Report,[string[]]$Names){
 foreach($name in $Names){if($Report.$name -isnot [bool] -or $Report.$name){throw ('Unexpected certification flag: '+$name)}}
}
function Assert-NraReadOnlyReport($r,[int]$ManifestCount){
 $names=@('PlatformRead','Syntax','Manifest','ProviderFixtures','NativeCaptureFixtures','SessionGuardFixtures','ManifestFixtures','DeploymentFixtures','CumulativeRunnerFixtures','Simulation','Encoding','DnsExecutionDenied','DhcpExecutionDenied','WINSOCK_CATALOG','WINSOCK_DUMP','TCPIP_INTERFACE_DUMP','LiveDiagnosis')
 $checks=@($r.Checks);$pass=@($checks|Where-Object Status -ceq 'PASS');$review=@($checks|Where-Object Status -ceq 'REVIEW_REQUIRED')
 if($r.Scope -cne 'WINDOWS_READ_ONLY_SMOKE' -or $r.Total -ne $names.Count -or $checks.Count -ne $names.Count -or ($checks.Name -join '|') -cne ($names -join '|') -or $r.Failed -ne 0 -or $r.Passed -ne $pass.Count -or $r.ReviewRequired -ne $review.Count -or ($pass.Count+$review.Count) -ne $names.Count){throw 'Read-only report inconsistent'}
 if($r.Platform.Manufacturer -notmatch 'VMware' -or $r.Platform.Model -notmatch 'VMware' -or $r.Platform.HypervisorPresent -isnot [bool] -or -not $r.Platform.HypervisorPresent){throw 'VMware guest required'}
 if($review.Count -gt 1 -or ($review.Count -eq 1 -and ($review[0].Name -cne 'WINSOCK_DUMP' -or $review[0].Data.Status -cne 'NATIVE_EMPTY_DUMP'))){throw 'Unexpected read-only review'}
 $dump=$checks|Where-Object Name -ceq 'WINSOCK_DUMP'
 if($dump.Data.BackupCertified -isnot [bool] -or $dump.Data.BackupCertified){throw 'Unexpected dump certification'}
 if($dump.Status -ceq 'PASS' -and ($dump.Data.Status -cne 'OBSERVED_READ_ONLY' -or $dump.Data.ContentPresent -isnot [bool] -or -not $dump.Data.ContentPresent)){throw 'Invalid dump PASS'}
 if($dump.Status -ceq 'REVIEW_REQUIRED' -and ($dump.Data.ContentPresent -isnot [bool] -or $dump.Data.ContentPresent -or $dump.Data.ExitCode -ne 0 -or $dump.Data.StderrBytes -ne 0)){throw 'Invalid empty dump review'}
 Assert-NraFalseFlags $r @('NativeRepairCertified','UnlockAuthorized','UacCertified','AclCertified','CmdLauncherCertified')
 $manifest=$checks|Where-Object Name -ceq 'Manifest'
 if($manifest.Data.Status -cne 'PACKAGE_INTEGRITY_OK' -or $manifest.Data.VerifiedFiles -ne $ManifestCount){throw 'Manifest count mismatch'}
 $markers=@{ProviderFixtures=39;NativeCaptureFixtures=44;SessionGuardFixtures=230;ManifestFixtures=24;DeploymentFixtures=39;CumulativeRunnerFixtures=16}
 foreach($key in $markers.Keys){$c=$checks|Where-Object Name -ceq $key;$n=$markers[$key];if($c.Data.RC -ne 0 -or $null -ne $c.Data.Failure -or ('TOTAL='+$n+' PASS='+$n+' FAIL=0') -cnotin @($c.Data.Lines)){throw ('Fixture result invalid: '+$key)}}
}
function Assert-NraDeploymentReport($r,[string]$ExpectedHash){
 $names=@('PlatformAndElevation','AnchoredArchive','WrongAnchorDenied','ProtectedStageRoot','ProtectedSubdirectories','ProtectedPayloads','DuplicateFileDenied','AlteredDataDenied','UnexpectedAceDenied','ProtectedManifestImport','ClosureForeignRootDenied','ClosurePreparedDenied','ClosureHandleExclusion','JournalExplicitAcl','JournalUnexpectedAceDenied','ClosureCancelledArchived','ClosureStaleWriterDenied','HistoricalArchiveVerified','HistoricalCorruptArchiveDenied','HistoricalClaimVerified','HistoricalRepeatClosure','HistoricalSecondArchiveVerified','ClosureIntentDenied','ClosureArchiveCollisionDenied')
 $checks=@($r.Checks)
 if($r.Scope -cne 'ISOLATED_SYNTHETIC_PROTECTED_DEPLOYMENT' -or $r.ExpectedZipSha256 -ine $ExpectedHash -or $r.ExpectedChecks -ne $names.Count -or $r.Executed -ne $names.Count -or $r.Passed -ne $names.Count -or $null -ne $r.Failure -or $checks.Count -ne $names.Count -or ($checks.Name -join '|') -cne ($names -join '|') -or @($checks|Where-Object {$_.Status -cne 'PASS' -or $null -ne $_.Error}).Count -ne 0 -or $r.NetworkMutationCommands -ne 0){throw 'Deployment report inconsistent'}
 Assert-NraFalseFlags $r @('NativeRepairCertified','UnlockAuthorized','UacCertified')
 $roots=@($r.SyntheticClosureRoots)
 if($roots.Count -ne 3 -or @($roots|Sort-Object -Unique).Count -ne 3){throw 'Synthetic closure roots invalid'}
 # The report does not authorize anything; verify the namespaces, not the live ACLs here.
 if($r.SyntheticRoot -cnotmatch '[\\/]NRA\.Deployment\.Smoke\.[0-9a-f]{32}\z'){throw 'Synthetic deployment root invalid'}
 foreach($path in $roots){if($path -cnotmatch '[\\/]NRA\.SessionClosure\.Smoke\.[0-9a-f]{32}\z'){throw 'Synthetic closure root invalid'}}
}
function Read-NraReportSnapshot([string]$Path){
 $f=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($f.Length -le 0 -or $f.Length -gt 2097152){throw 'Report size invalid'}
  $b=[byte[]]::new([int]$f.Length);$offset=0
  while($offset -lt $b.Length){$n=$f.Read($b,$offset,$b.Length-$offset);if($n -le 0){throw 'Report truncated'};$offset+=$n}
  if($f.ReadByte() -ne -1){throw 'Report changed'}
 }finally{$f.Dispose()}
 $sha=[Security.Cryptography.SHA256]::Create();try{$hash=[BitConverter]::ToString($sha.ComputeHash($b)).Replace('-','')}finally{$sha.Dispose()}
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($b).TrimStart([char]0xFEFF)
 [pscustomobject]@{Hash=$hash;Report=(ConvertFrom-Json -InputObject $text -ErrorAction Stop)}
}
try{
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required'}
 if(-not $SnapshotConfirmed){throw 'Snapshot confirmation required'}
 $root=Split-Path $PSScriptRoot -Parent
 $zip=(Resolve-Path -LiteralPath $ZipPath -ErrorAction Stop).Path
 $boot=Join-Path $PSScriptRoot 'Run-WindowsDeploymentLab.ps1';$launcher=Join-Path $PSScriptRoot 'Start-WindowsDeploymentLab.ps1'
 $integrityPath=Join-Path $root 'Integration/PackageIntegrity.psm1';$manifestPath=Join-Path $root 'SHA256SUMS.txt'
 $exe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
 $desktop=[Environment]::GetFolderPath('DesktopDirectory');if(-not [IO.Directory]::Exists($desktop)){throw 'Desktop unavailable'}
 function VerifyAnchors {Assert-NraHash $zip $ExpectedZipSha256;Assert-NraHash $boot $ExpectedBootstrapSha256;Assert-NraHash $launcher $ExpectedLauncherSha256;Assert-NraHash $integrityPath $ExpectedIntegritySha256;Assert-NraHash $manifestPath $ExpectedManifestSha256}
 Write-Host '=== INTEGRITA PREVENTIVA ===';VerifyAnchors
 Import-Module $integrityPath -Force -ErrorAction Stop
 $i=Confirm-PackageIntegrity $root;if($i.Status -cne 'PACKAGE_INTEGRITY_OK'){throw 'Manifest failed'}
 Write-Host ('PACKAGE_INTEGRITY_OK Files='+$i.VerifiedFiles)
 Write-Host '=== COLLAUDO NON ELEVATO ==='
 $output=@(& $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Run-WindowsReadOnlyChecks.ps1')|ForEach-Object{Write-Host $_;[string]$_});$rc=$LASTEXITCODE
 if($rc -notin @(0,2)){throw ('Unexpected read-only exit code '+$rc)}
 $reportLines=@($output|Where-Object{$_ -like 'REPORT=*'});$hashLines=@($output|Where-Object{$_ -like 'SHA256=*'})
 if($reportLines.Count -ne 1 -or $hashLines.Count -ne 1 -or $hashLines[0] -cnotmatch '\ASHA256=[0-9A-Fa-f]{64}\z'){throw 'Read-only report missing'}
 $path=[IO.Path]::GetFullPath($reportLines[0].Substring(7));if([IO.Path]::GetDirectoryName($path) -ine $desktop -or [IO.Path]::GetFileName($path) -cnotmatch '\ANRA_WindowsReadOnly_[0-9a-f]{32}\.json\z'){throw 'Unexpected read-only report path'}
 $snapshot=Read-NraReportSnapshot $path
 if($snapshot.Hash -ine $hashLines[0].Substring(7)){throw 'Read-only report SHA256 mismatch'}
 Assert-NraReadOnlyReport $snapshot.Report $i.VerifiedFiles
 if(($snapshot.Report.ReviewRequired -eq 0 -and $rc -ne 0) -or ($snapshot.Report.ReviewRequired -gt 0 -and $rc -ne 2)){throw 'Read-only RC inconsistent'}
 Write-Host 'READ_ONLY_REPORT_VERIFIED'
 # Recheck source anchors before the single UAC acceptance. Rejection was observed on the identical launcher in dev31.
 VerifyAnchors;$i2=Confirm-PackageIntegrity $root;if($i2.Status -cne 'PACKAGE_INTEGRITY_OK' -or $i2.VerifiedFiles -ne $i.VerifiedFiles){throw 'Package changed'}
 $before=@(Get-ChildItem -LiteralPath $desktop -Filter 'NRA_WindowsDeployment_*.json' -File|ForEach-Object FullName)
 Write-Host '=== UAC: PREMI SI ===' -ForegroundColor Yellow
 & $exe -NoProfile -ExecutionPolicy Bypass -File $launcher -ZipPath $zip -ExpectedZipSha256 $ExpectedZipSha256 -BootstrapPath $boot -ExpectedBootstrapSha256 $ExpectedBootstrapSha256 -SnapshotConfirmed
 $rc=$LASTEXITCODE
 $new=@(Get-ChildItem -LiteralPath $desktop -Filter 'NRA_WindowsDeployment_*.json' -File|Where-Object{$_.FullName -notin $before})
 foreach($f in $new){Write-Host ('REPORT='+$f.FullName);Write-Host ('SHA256='+(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash)}
 if($rc -ne 0 -or $new.Count -ne 1){throw ('Deployment not verified; RC='+$rc+' reports='+$new.Count)}
 $snapshot=Read-NraReportSnapshot $new[0].FullName
 Assert-NraDeploymentReport $snapshot.Report $ExpectedZipSha256
 Write-Host ('DEPLOYMENT_REPORT_SHA256='+$snapshot.Hash)
 Write-Host ('EXPECTED='+$snapshot.Report.ExpectedChecks+' EXECUTED='+$snapshot.Report.Executed+' PASS='+$snapshot.Report.Passed)
 Write-Host 'COLLAUDO CUMULATIVO TERMINATO - NESSUNA RIPARAZIONE O SBLOCCO OPERATIVO AUTORIZZATO' -ForegroundColor Green
 exit 0
}catch{Write-Host ('LAB_STOP: '+$_.Exception.Message);exit 2}
