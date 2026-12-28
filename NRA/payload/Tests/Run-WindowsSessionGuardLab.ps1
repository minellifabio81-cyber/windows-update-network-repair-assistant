# Windows-only isolated ACL / lock smoke. Never touches operational session storage.
[CmdletBinding()]param([switch]$SnapshotConfirmed)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){Write-Host 'BLOCKED: Windows PowerShell 5.1 x64 required';exit 20}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Host 'BLOCKED: elevated lab console required';exit 21}
if(-not $SnapshotConfirmed){Write-Host 'BLOCKED: snapshot confirmation required';exit 22}
$root=$null;$checks=New-Object 'System.Collections.Generic.List[object]'
function Check([string]$Name,[scriptblock]$Block){
 try{& $Block;$checks.Add([pscustomobject]@{Name=$Name;Status='PASS';Error=$null});Write-Host ($Name+': PASS')}
 catch{$checks.Add([pscustomobject]@{Name=$Name;Status='FAIL';Error=$_.Exception.Message});Write-Host ($Name+': FAIL '+$_.Exception.Message);throw}
}
function ExpectBlocked([scriptblock]$Block,[string]$Pattern){
 $caught=$null;try{& $Block}catch{$caught=$_}
 if($null -eq $caught -or $caught.Exception.Message -notlike $Pattern){throw ('Expected refusal '+$Pattern+'; observed '+$caught)}
}
$failed=$null
try{
 $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15 -ErrorAction Stop
 if($cs.Manufacturer -notmatch 'VMware' -or $cs.Model -notmatch 'VMware' -or $cs.HypervisorPresent -ne $true){throw 'VMware guest required; not a physical-PC test'}
 $package=Split-Path $PSScriptRoot -Parent
 Import-Module (Join-Path $package 'Integration/PackageIntegrity.psm1') -Force -ErrorAction Stop
 $integrity=Confirm-PackageIntegrity $package
 $module=Import-Module (Join-Path $package 'Integration/StandaloneSession.psm1') -Force -PassThru -ErrorAction Stop
 Assert-StandaloneWindows
 $base=[Environment]::GetFolderPath('CommonApplicationData');if([string]::IsNullOrWhiteSpace($base)){throw 'ProgramData unavailable'}
 $d=[IO.DirectoryInfo]::new($base);while($null -ne $d){if([IO.File]::GetAttributes($d.FullName) -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe ancestor'};$d=$d.Parent}
 $root=Join-Path $base ('NRA.SessionGuard.Smoke.'+[guid]::NewGuid().ToString('N'))
 if(Test-Path -LiteralPath $root){throw 'Unexpected existing smoke path'}
 $id=[guid]::NewGuid().ToString('N');$lockPath=Join-Path $root 'Active.session';$sessionPath=Join-Path $root ('Session_'+$id)
 $session=[pscustomobject]@{Root=$root;Path=$sessionPath;Id=$id;Next=1;Mode='DNS'}
 Check 'ProtectedRoot' {& $module {param($p)[void][IO.Directory]::CreateDirectory($p,(New-StandaloneAcl));Assert-StandaloneRoot $p} $root}
 Check 'ProtectedSession' {& $module {param($p)[void][IO.Directory]::CreateDirectory($p,(New-StandaloneAcl));Assert-StandaloneRoot $p} $sessionPath}
 Check 'LockCreateAndVerify' {
  & $module {param($p,$id,$s,$r)New-StandaloneLockFile $p $id;$h=Open-StandaloneSessionLockAtRoot $s $r;try{if((Read-StandaloneLockStream $h) -cne $id){throw 'Readback mismatch'}}finally{$h.Dispose()}} $lockPath $id $session $root
 }
 Check 'DuplicateLockDenied' {
  # Existing lock must not be overwritten. Accept only the native IO refusal.
  $caught=$null;try{& $module {param($p,$id)New-StandaloneLockFile $p $id} $lockPath $id}catch{$caught=$_}
  if($null -eq $caught -or $caught.Exception.GetBaseException() -isnot [IO.IOException]){throw 'Expected existing-file IOException'}
  if([IO.File]::ReadAllText($lockPath) -cne $id){throw 'Existing lock changed'}
 }
 Check 'ExclusiveHandle' {
  $h=& $module {param($s,$r)Open-StandaloneSessionLockAtRoot $s $r} $session $root
  try{
   $other=$null;$caught=$null;try{$other=[IO.FileStream]::new($lockPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}catch{$caught=$_}finally{if($null -ne $other){$other.Dispose()}}
   if($null -eq $caught -or $caught.Exception.GetBaseException() -isnot [IO.IOException]){throw 'Expected sharing violation'}
  }finally{$h.Dispose()}
 }
 Check 'AppendPrepared' {& $module {param($s,$r)Add-StandaloneEventAtRoot $s PREPARED 'DNS laboratory only; no automatic recovery' $r} $session $root;if($session.Next -ne 2){throw 'Sequence mismatch'}}
 Check 'StaleAppendDenied' {
  $stale=[pscustomobject]@{Root=$root;Path=$sessionPath;Id=$id;Next=1;Mode='DNS'}
  ExpectBlocked {& $module {param($s,$r)Add-StandaloneEventAtRoot $s AUTHORIZED 'synthetic only' $r} $stale $root} '*Stale session sequence*'
 }
 Check 'AppendCancelled' {& $module {param($s,$r)Add-StandaloneEventAtRoot $s CANCELLED 'synthetic only' $r} $session $root;if($session.Next -ne 3){throw 'Sequence mismatch'}}
 Check 'TerminalAppendDenied' {ExpectBlocked {& $module {param($s,$r)Add-StandaloneEventAtRoot $s AUTHORIZED 'synthetic only' $r} $session $root} '*Invalid journal transition*'}
 Check 'OperationalRootIsolation' {ExpectBlocked {Assert-StandaloneWindows; & $module {param($s)Assert-StandaloneSession $s} $session} '*Session path mismatch*'}
 Check 'LockRetained' {
  if([IO.File]::ReadAllText($lockPath) -cne $id){throw 'Lock missing or changed'}
  if(@([IO.Directory]::EnumerateFileSystemEntries($sessionPath)).Count -ne 2){throw 'Unexpected journal members'}
 }
 Check 'UnexpectedAceDenied' {
  # Modify ONLY this synthetic smoke lock, then restore its original DACL.
  $original=Get-Acl -LiteralPath $lockPath -ErrorAction Stop
  $changed=Get-Acl -LiteralPath $lockPath -ErrorAction Stop
  $changed.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'Read','Allow'))
  try{
   Set-Acl -LiteralPath $lockPath -AclObject $changed -ErrorAction Stop
   ExpectBlocked {& $module {param($s,$r)$h=Open-StandaloneSessionLockAtRoot $s $r;$h.Dispose()} $session $root} '*Unexpected lock ACL*'
  }finally{Set-Acl -LiteralPath $lockPath -AclObject $original -ErrorAction Stop}
 }
 Check 'RestoredAclVerified' {& $module {param($s,$r)$h=Open-StandaloneSessionLockAtRoot $s $r;$h.Dispose()} $session $root}
}catch{$failed=$_.Exception.Message;Write-Host ('LAB_STOP: '+$failed)}
try{
 $desktop=[Environment]::GetFolderPath('DesktopDirectory');if(-not [IO.Directory]::Exists($desktop)){throw 'Desktop unavailable'}
 $report=Join-Path $desktop ('NRA_WindowsSessionGuard_'+[guid]::NewGuid().ToString('N')+'.json')
 $passed=@($checks|Where-Object Status -ceq 'PASS').Count
 $data=[ordered]@{Scope='ISOLATED_SYNTHETIC_ACL_LOCK_SMOKE';NativeRepairCertified=$false;UacCertified=$false;UnlockAuthorized=$false;NetworkMutationCommands=0;SyntheticRoot=$root;ExpectedChecks=13;Executed=$checks.Count;Passed=$passed;Failure=$failed;Checks=@($checks.ToArray())}
 $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $data -Depth 8))
 $f=[IO.FileStream]::new($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 Write-Host ('REPORT='+$report);Write-Host ('SHA256='+(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash);Write-Host ('EXPECTED=13 EXECUTED='+$checks.Count+' PASS='+$passed);Write-Host ('SYNTHETIC_ROOT='+$root)
 if($failed -or $passed -ne 13){exit 2};exit 0
}catch{Write-Host ('REPORT_FAILED: '+$_.Exception.Message);exit 2}
