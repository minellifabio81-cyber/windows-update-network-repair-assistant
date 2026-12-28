# Synthetic protected deployment only. No repair, no operational root, no automatic elevation.
[CmdletBinding()]param([Parameter(Mandatory)][string]$ZipPath,[Parameter(Mandatory)][string]$ExpectedZipSha256,[switch]$SnapshotConfirmed)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function Get-NraByteHash([byte[]]$Bytes){
 $sha=[Security.Cryptography.SHA256]::Create();try{[BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Assert-NraZipName([string]$Name){
 if($Name -cnotmatch '\A(?:AVVIA_DIAGNOSTICA_RETE\.cmd|README\.txt|SHA256SUMS\.txt|(?:Integration|Network|Tests)/[A-Za-z0-9_.-]+)\z'){throw 'Invalid archive member path'}
 foreach($part in $Name.Split('/')){if($part -in @('.','..') -or $part.EndsWith('.') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)'){throw 'Reserved archive member path'}}
}
function Read-NraVerifiedZip([string]$Path,[string]$Expected){
 # One byte snapshot, bounded before allocation. The exact bytes hashed are the bytes parsed.
 if($Expected -cnotmatch '\A[0-9a-fA-F]{64}\z'){throw 'Expected independent ZIP SHA256 required'}
 $file=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($file.Length -le 0 -or $file.Length -gt 16777216){throw 'ZIP size invalid'}
  $bytes=[byte[]]::new([int]$file.Length);$offset=0
  while($offset -lt $bytes.Length){$n=$file.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'ZIP truncated'};$offset+=$n}
  if($file.ReadByte() -ne -1){throw 'ZIP changed'}
 }finally{$file.Dispose()}
 if((Get-NraByteHash $bytes) -cne $Expected.ToLowerInvariant()){throw 'ZIP SHA256 mismatch'}
 Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
 $memory=[IO.MemoryStream]::new($bytes,$false);$archive=$null
 $files=@{};$total=0L
 try{
  $archive=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read,$false)
  if($archive.Entries.Count -lt 1 -or $archive.Entries.Count -gt 128){throw 'ZIP member count invalid'}
  foreach($entry in $archive.Entries){
   $name=$entry.FullName;Assert-NraZipName $name
   if($files.ContainsKey($name)){throw 'Duplicate archive member'}
   # Never restore archive attributes. Reject symlinks and other nonregular Unix objects if marked.
   $kind=($entry.ExternalAttributes -shr 16) -band 0xF000
   if($kind -notin @(0,0x8000) -or ($entry.ExternalAttributes -band 0x410)){throw 'Nonregular archive member'}
   if($entry.Length -lt 0 -or $entry.Length -gt 2097152){throw 'ZIP member size invalid'}
   $total+=$entry.Length;if($total -gt 8388608){throw 'ZIP expanded size invalid'}
   $payload=[byte[]]::new([int]$entry.Length);$offset=0;$s=$entry.Open()
   try{while($offset -lt $payload.Length){$n=$s.Read($payload,$offset,$payload.Length-$offset);if($n -le 0){throw 'ZIP member truncated'};$offset+=$n};if($s.ReadByte() -ne -1){throw 'ZIP member exceeds declared size'}}finally{$s.Dispose()}
   $files[$name]=[pscustomobject]@{Name=$name;Bytes=$payload;Hash=(Get-NraByteHash $payload)}
  }
 }finally{if($null -ne $archive){$archive.Dispose()}else{$memory.Dispose()}}
 foreach($required in @('SHA256SUMS.txt','README.txt','AVVIA_DIAGNOSTICA_RETE.cmd','Integration/PackageIntegrity.psm1','Tests/Run-WindowsDeploymentLab.ps1','Tests/Run-WindowsSessionGuardLab.ps1','Network/NetworkRepair_ReadOnly.ps1')){if(-not $files.ContainsKey($required) -or $files[$required].Name -cne $required){throw 'Required archive member missing'}}
 $manifest=$files['SHA256SUMS.txt'].Bytes
 if($manifest.Length -lt 1 -or $manifest.Length -gt 1048576){throw 'Manifest size invalid'}
 foreach($b in $manifest){if($b -ne 13 -and $b -ne 10 -and ($b -lt 32 -or $b -gt 126)){throw 'Manifest is not ASCII'}}
 $reader=[IO.StringReader]::new([Text.Encoding]::ASCII.GetString($manifest));$seen=@{}
 try{while($null -ne ($line=$reader.ReadLine())){
  if($line -cnotmatch '\A([0-9a-f]{64})  (.+)\z'){throw 'Invalid manifest line'}
  $hash=$Matches[1];$name=$Matches[2];Assert-NraZipName $name
  if($name -ieq 'SHA256SUMS.txt' -or $seen.ContainsKey($name)){throw 'Duplicate manifest member'}
  if(-not $files.ContainsKey($name) -or $files[$name].Name -cne $name -or $files[$name].Hash -cne $hash){throw 'Manifest payload mismatch'}
  $seen[$name]=$true
 }}finally{$reader.Dispose()}
 if($seen.Count -ne ($files.Count-1)){throw 'Manifest coverage mismatch'}
 # Fixed set of top-level directories, no unknown root paths; no writes have occurred.
 return $files
}
function New-NraStageAcl([bool]$Directory){
 if($Directory){$a=[Security.AccessControl.DirectorySecurity]::new()}else{$a=[Security.AccessControl.FileSecurity]::new()}
 $a.SetAccessRuleProtection($true,$false);$a.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 foreach($sid in @('S-1-5-32-544','S-1-5-18')){
  $identity=[Security.Principal.SecurityIdentifier]::new($sid)
  if($Directory){$r=[Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')}else{$r=[Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','Allow')}
  $a.AddAccessRule($r)
 };return $a
}
function Assert-NraStageAcl([string]$Path,[bool]$Directory){
 $attributes=[IO.File]::GetAttributes($Path)
 if(($attributes -band [IO.FileAttributes]::ReparsePoint) -or ([bool]($attributes -band [IO.FileAttributes]::Directory) -ne $Directory)){throw 'Unsafe staged object'}
 $a=Get-Acl -LiteralPath $Path -ErrorAction Stop
 if(-not $a.AreAccessRulesProtected -or $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne 'S-1-5-32-544'){throw 'Unsafe staged owner or inheritance'}
 $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));$seen=@{};if($rules.Count -ne 2){throw 'Unexpected staged ACL'}
 $expectedFlags=0;if($Directory){$expectedFlags=3}
 foreach($r in $rules){$sid=$r.IdentityReference.Value;if($sid -notin @('S-1-5-32-544','S-1-5-18') -or $seen.ContainsKey($sid) -or $r.IsInherited -or $r.AccessControlType -ne 'Allow' -or $r.FileSystemRights -ne 'FullControl' -or [int]$r.InheritanceFlags -ne $expectedFlags -or $r.PropagationFlags -ne 'None'){throw 'Unexpected staged ACE'};$seen[$sid]=$true}
}
function New-NraStageFile([string]$Path,[byte[]]$Bytes){
 $f=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,(New-NraStageAcl $false))
 try{$f.Write($Bytes,0,$Bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function Assert-NraStage([string]$Root,$Files){
 Assert-NraStageAcl $Root $true
 $dirs=@('Integration','Network','Tests');$seen=@{};$seenDirs=@{}
 foreach($p in [IO.Directory]::EnumerateFileSystemEntries($Root)){
  $name=[IO.Path]::GetFileName($p)
  if($name -cin $dirs){Assert-NraStageAcl $p $true;$seenDirs[$name]=$true
   foreach($child in [IO.Directory]::EnumerateFileSystemEntries($p)){$rel=$name+'/'+[IO.Path]::GetFileName($child);Assert-NraStageAcl $child $false;if(-not $Files.ContainsKey($rel) -or $Files[$rel].Name -cne $rel -or $seen.ContainsKey($rel)){throw 'Unexpected staged member'};if((Get-FileHash -LiteralPath $child -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Files[$rel].Hash){throw 'Staged hash mismatch'};$seen[$rel]=$true}
  }else{Assert-NraStageAcl $p $false;if(-not $Files.ContainsKey($name) -or $Files[$name].Name -cne $name -or $seen.ContainsKey($name)){throw 'Unexpected staged member'};if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Files[$name].Hash){throw 'Staged hash mismatch'};$seen[$name]=$true}
 }
 if($seen.Count -ne $Files.Count -or $seenDirs.Count -ne 3){throw 'Staged coverage mismatch'}
}
function Invoke-NraDeploymentLab {
 param([string]$ZipPath,[string]$ExpectedZipSha256,[bool]$SnapshotConfirmed)
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated lab console required'}
 if(-not $SnapshotConfirmed){throw 'Snapshot confirmation required'}
 $checks=New-Object 'System.Collections.Generic.List[object]';$stage=$null;$failure=$null;$files=$null
 $expectedNames=@('PlatformAndElevation','AnchoredArchive','WrongAnchorDenied','ProtectedStageRoot','ProtectedSubdirectories','ProtectedPayloads','DuplicateFileDenied','AlteredDataDenied','UnexpectedAceDenied','ProtectedManifestImport','ClosureForeignRootDenied','ClosurePreparedDenied','ClosureHandleExclusion','JournalExplicitAcl','JournalUnexpectedAceDenied','ClosureCancelledArchived','ClosureStaleWriterDenied','HistoricalArchiveVerified','HistoricalCorruptArchiveDenied','HistoricalClaimVerified','HistoricalRepeatClosure','HistoricalSecondArchiveVerified','ClosureIntentDenied','ClosureArchiveCollisionDenied')
 $expectedCount=$expectedNames.Count;$closureRoots=@();$sm=$null
 function Check([string]$Name,[scriptblock]$Block){try{& $Block;$checks.Add([pscustomobject]@{Name=$Name;Status='PASS';Error=$null});Write-Host ($Name+': PASS')}catch{$checks.Add([pscustomobject]@{Name=$Name;Status='FAIL';Error=$_.Exception.Message});Write-Host ($Name+': FAIL '+$_.Exception.Message);throw}}
 function ExpectBlocked([scriptblock]$Block,[string]$Pattern){$caught=$null;try{& $Block}catch{$caught=$_};if($null -eq $caught -or $caught.Exception.Message -notlike $Pattern){throw ('Expected refusal '+$Pattern+'; observed '+$caught)}}
 try{
  Check 'PlatformAndElevation' {$cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15 -ErrorAction Stop;if($cs.Manufacturer -notmatch 'VMware' -or $cs.Model -notmatch 'VMware' -or $cs.HypervisorPresent -ne $true){throw 'VMware guest required; not VM attestation'}}
  # Assign outside Check's child scope.
  try{$files=Read-NraVerifiedZip $ZipPath $ExpectedZipSha256;$checks.Add([pscustomobject]@{Name='AnchoredArchive';Status='PASS';Error=$null});Write-Host ('AnchoredArchive: PASS Files='+$files.Count)}catch{$checks.Add([pscustomobject]@{Name='AnchoredArchive';Status='FAIL';Error=$_.Exception.Message});Write-Host ('AnchoredArchive: FAIL '+$_.Exception.Message);throw}
  Check 'WrongAnchorDenied' {$wrong='0'*64;if($wrong -ieq $ExpectedZipSha256){$wrong='1'*64};ExpectBlocked {Read-NraVerifiedZip $ZipPath $wrong} '*ZIP SHA256 mismatch*'}
  $base=[Environment]::GetFolderPath('CommonApplicationData');if([string]::IsNullOrWhiteSpace($base)){throw 'ProgramData unavailable'}
  $d=[IO.DirectoryInfo]::new($base);while($null -ne $d){if([IO.File]::GetAttributes($d.FullName) -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe ancestor'};$d=$d.Parent}
  $stage=Join-Path $base ('NRA.Deployment.Smoke.'+[guid]::NewGuid().ToString('N'))
  Check 'ProtectedStageRoot' {if(Test-Path -LiteralPath $stage){throw 'Stage already exists'};[void][IO.Directory]::CreateDirectory($stage,(New-NraStageAcl $true));Assert-NraStageAcl $stage $true}
  Check 'ProtectedSubdirectories' {foreach($name in @('Integration','Network','Tests')){$p=Join-Path $stage $name;[void][IO.Directory]::CreateDirectory($p,(New-NraStageAcl $true));Assert-NraStageAcl $p $true}}
  Check 'ProtectedPayloads' {foreach($entry in $files.Values){$p=Join-Path $stage $entry.Name;New-NraStageFile $p $entry.Bytes;Assert-NraStageAcl $p $false};Assert-NraStage $stage $files}
  Check 'DuplicateFileDenied' {$p=Join-Path $stage 'README.txt';$caught=$null;try{New-NraStageFile $p ([byte[]]@(1))}catch{$caught=$_};if($null -eq $caught -or $caught.Exception.GetBaseException() -isnot [IO.IOException]){throw 'Expected create-new refusal'};Assert-NraStage $stage $files}
  Check 'AlteredDataDenied' {$p=Join-Path $stage 'README.txt';try{[IO.File]::WriteAllBytes($p,[byte[]]@(1));ExpectBlocked {Assert-NraStage $stage $files} '*Staged hash mismatch*'}finally{[IO.File]::WriteAllBytes($p,$files['README.txt'].Bytes)};Assert-NraStage $stage $files}
  Check 'UnexpectedAceDenied' {$p=Join-Path $stage 'README.txt';$original=Get-Acl -LiteralPath $p;$changed=Get-Acl -LiteralPath $p;$changed.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'Read','Allow'));try{Set-Acl -LiteralPath $p -AclObject $changed;ExpectBlocked {Assert-NraStage $stage $files} '*Unexpected staged ACL*'}finally{Set-Acl -LiteralPath $p -AclObject $original};Assert-NraStage $stage $files}
  Check 'ProtectedManifestImport' {Assert-NraStage $stage $files; $m=Import-Module (Join-Path $stage 'Integration/PackageIntegrity.psm1') -Force -PassThru -ErrorAction Stop;try{$r=Confirm-PackageIntegrity $stage;if($r.Status -cne 'PACKAGE_INTEGRITY_OK' -or $r.VerifiedFiles -ne ($files.Count-1)){throw 'Protected manifest check failed'}}finally{Remove-Module $m -ErrorAction Stop}}
  # Import only from the verified protected payload; run two brand-new synthetic roots.
  Assert-NraStage $stage $files
  $sm=Import-Module (Join-Path $stage 'Integration/StandaloneSession.psm1') -Force -PassThru -ErrorAction Stop
  function New-ClosureFixture([string]$Mode){
   $p=Join-Path $base ('NRA.SessionClosure.Smoke.'+[guid]::NewGuid().ToString('N'))
   & $sm {param($p,$mode)
    Assert-StandaloneSyntheticClosureRoot $p
    if(Test-Path -LiteralPath $p){throw 'Closure root exists'}
    $id=[guid]::NewGuid().ToString('N');$sp=Join-Path $p ('Session_'+$id)
    [void][IO.Directory]::CreateDirectory($p,(New-StandaloneAcl));Assert-StandaloneRoot $p
    [void][IO.Directory]::CreateDirectory($sp,(New-StandaloneAcl));Assert-StandaloneRoot $sp
    New-StandaloneLockFile (Join-Path $p 'Active.session') $id
    $s=[pscustomobject]@{Root=$p;Path=$sp;Id=$id;Next=1;Mode=$mode}
    Add-StandaloneEventAtRoot $s PREPARED ($mode+' laboratory only; no automatic recovery') $p
    $s
   } $p $Mode
  }
  $s=New-ClosureFixture 'DNS';$closureRoots+=@($s.Root)
  Check 'ClosureForeignRootDenied' {
   # Use the known protected stage path, not the operational root, to test namespace rejection.
   ExpectBlocked {& $sm {param($s,$r)Complete-StandaloneSyntheticNoIntent $s $r} $s $stage} '*Synthetic closure root required*'
  }
  Check 'ClosurePreparedDenied' {
   ExpectBlocked {& $sm {param($s)Complete-StandaloneSyntheticNoIntent $s $s.Root} $s} '*No-intent terminal archive refused*'
   if([IO.File]::ReadAllText((Join-Path $s.Root 'Active.session')) -cne $s.Id){throw 'Prepared lock changed'}
  }
  Check 'ClosureHandleExclusion' {
   $h=& $sm {param($s)Open-StandaloneSessionLockAtRoot $s $s.Root -ArchiveHandle} $s
   try{
    $other=$null;$caught=$null;try{$other=[IO.FileStream]::new((Join-Path $s.Root 'Active.session'),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}catch{$caught=$_}finally{if($null -ne $other){$other.Dispose()}}
    if($null -eq $caught -or $caught.Exception.GetBaseException() -isnot [IO.IOException]){throw 'Expected closure handle sharing refusal'}
   }finally{$h.Dispose()}
  }
  Check 'JournalExplicitAcl' {
   $p=Join-Path $s.Path '001_PREPARED.json';Assert-NraStageAcl $p $false
   & $sm {param($p)Assert-StandaloneLockAcl $p} $p
  }
  Check 'JournalUnexpectedAceDenied' {
   $p=Join-Path $s.Path '001_PREPARED.json';$original=Get-Acl -LiteralPath $p;$changed=Get-Acl -LiteralPath $p
   $changed.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'Read','Allow'))
   try{Set-Acl -LiteralPath $p -AclObject $changed;ExpectBlocked {& $sm {param($s)Add-StandaloneEventAtRoot $s CANCELLED '' $s.Root} $s} '*Unexpected lock ACL*'}finally{Set-Acl -LiteralPath $p -AclObject $original}
   Assert-NraStageAcl $p $false
   if($s.Next -ne 2 -or (Test-Path -LiteralPath (Join-Path $s.Path '002_CANCELLED.json'))){throw 'Unexpected append after journal ACL refusal'}
  }
  Check 'ClosureCancelledArchived' {
   & $sm {param($s)Add-StandaloneEventAtRoot $s CANCELLED '' $s.Root} $s
   $before=@(Get-ChildItem -LiteralPath $s.Path -File|Sort-Object Name|ForEach-Object{(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash})
   $result=& $sm {param($s)Complete-StandaloneSyntheticNoIntent $s $s.Root} $s
   if($result.Status -cne 'SYNTHETIC_NO_INTENT_ARCHIVED' -or $result.UnlockAuthorized -or $result.RepairCertified -or $result.RetryAuthorized){throw 'Unexpected archive result'}
   Assert-NraStageAcl $result.Archive $false
   $after=@(Get-ChildItem -LiteralPath $s.Path -File|Sort-Object Name|ForEach-Object{(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash})
   if($before.Count -ne 2 -or ($before -join '|') -cne ($after -join '|')){throw 'Journal changed during archive'}
  }
  Check 'ClosureStaleWriterDenied' {
   $caught=$null;try{& $sm {param($s)Add-StandaloneEventAtRoot $s AUTHORIZED 'stale synthetic writer' $s.Root} $s}catch{$caught=$_}
   if($null -eq $caught -or $caught.Exception.GetBaseException() -isnot [IO.IOException]){throw 'Stale writer was not refused by missing lock'}
   if(Test-Path -LiteralPath (Join-Path $s.Root 'Active.session')){throw 'Stale writer recreated lock'}
  }
  Check 'HistoricalArchiveVerified' {
   & $sm {param($s)Assert-StandaloneSyntheticClosureRoot $s.Root;Assert-StandaloneHistoryAtRoot $s.Root} $s
  }
  Check 'HistoricalCorruptArchiveDenied' {
   $arch=Join-Path $s.Root ('Closed.'+$s.Id+'.session');$original=[IO.File]::ReadAllBytes($arch)
   try{
    [IO.File]::WriteAllText($arch,('0'*32),[Text.Encoding]::ASCII)
    ExpectBlocked {& $sm {param($s)Assert-StandaloneHistoryAtRoot $s.Root} $s} '*Historical lock mismatch*'
   }finally{[IO.File]::WriteAllBytes($arch,$original)}
   & $sm {param($s)Assert-StandaloneHistoryAtRoot $s.Root} $s
  }
  $newId=[guid]::NewGuid().ToString('N')
  Check 'HistoricalClaimVerified' {
   & $sm {param($s,$id)Assert-StandaloneSyntheticClosureRoot $s.Root;New-StandaloneLockFile (Join-Path $s.Root 'Active.session') $id;Assert-StandaloneHistoryAtRoot $s.Root $id} $s $newId
   ExpectBlocked {& $sm {param($s)Assert-StandaloneHistoryAtRoot $s.Root} $s} '*Active lock state inconsistent*'
   if([IO.File]::ReadAllText((Join-Path $s.Root 'Active.session')) -cne $newId){throw 'Historical claim changed'}
  }
  Check 'HistoricalRepeatClosure' {
   & $sm {param($s,$id)
    Assert-StandaloneSyntheticClosureRoot $s.Root;Assert-StandaloneHistoryAtRoot $s.Root $id
    $path=Join-Path $s.Root ('Session_'+$id)
    [void][IO.Directory]::CreateDirectory($path,(New-StandaloneAcl));Assert-StandaloneRoot $path
    $second=[pscustomobject]@{Root=$s.Root;Path=$path;Id=$id;Next=1;Mode='DHCP'}
    Add-StandaloneEventAtRoot $second PREPARED 'DHCP laboratory only; no automatic recovery' $s.Root
    Add-StandaloneEventAtRoot $second AUTHORIZED ('RestoreId=1; Description=NRA_DHCP_LAB_'+$id) $s.Root
    Add-StandaloneEventAtRoot $second BLOCKED 'Synthetic prerequisite; no command' $s.Root
    $result=Complete-StandaloneSyntheticHistoryNoIntent $second $s.Root
    if($result.Status -cne 'SYNTHETIC_HISTORY_ARCHIVED' -or $result.UnlockAuthorized -or $result.RepairCertified -or $result.RetryAuthorized){throw 'Unexpected repeat archive outcome'}
   } $s $newId
  }
  Check 'HistoricalSecondArchiveVerified' {
   & $sm {param($s,$id)
    Assert-StandaloneHistoryAtRoot $s.Root
    $ids=@(Get-StandaloneOperationalHistoryShape $s.Root)
    if($ids.Count -ne 2 -or $s.Id -cnotin $ids -or $id -cnotin $ids){throw 'Expected two archived sessions'}
   } $s $newId
  }
  $s2=New-ClosureFixture 'DHCP';$closureRoots+=@($s2.Root)
  Check 'ClosureIntentDenied' {
   & $sm {param($s)Add-StandaloneEventAtRoot $s AUTHORIZED 'synthetic only' $s.Root;Add-StandaloneEventAtRoot $s INTENT 'synthetic only' $s.Root} $s2
   ExpectBlocked {& $sm {param($s)Complete-StandaloneSyntheticNoIntent $s $s.Root} $s2} '*No-intent terminal archive refused*'
   if([IO.File]::ReadAllText((Join-Path $s2.Root 'Active.session')) -cne $s2.Id){throw 'Intent lock changed'}
  }
  $s3=New-ClosureFixture 'DNS';$closureRoots+=@($s3.Root)
  Check 'ClosureArchiveCollisionDenied' {
   & $sm {param($s)Add-StandaloneEventAtRoot $s CANCELLED 'synthetic only' $s.Root;New-StandaloneLockFile (Join-Path $s.Root ('Closed.'+$s.Id+'.session')) ('0'*32)} $s3
   ExpectBlocked {& $sm {param($s)Complete-StandaloneSyntheticNoIntent $s $s.Root} $s3} '*Unexpected closure root member*'
   if([IO.File]::ReadAllText((Join-Path $s3.Root 'Active.session')) -cne $s3.Id -or [IO.File]::ReadAllText((Join-Path $s3.Root ('Closed.'+$s3.Id+'.session'))) -cne ('0'*32)){throw 'Collision changed evidence'}
  }
 }catch{$failure=$_.Exception.Message;Write-Host ('LAB_STOP: '+$failure)}
 if($null -ne $sm){Remove-Module $sm -ErrorAction SilentlyContinue}
 $passed=@($checks|Where-Object Status -ceq 'PASS').Count
 $data=[ordered]@{Scope='ISOLATED_SYNTHETIC_PROTECTED_DEPLOYMENT';ExpectedChecks=$expectedCount;Executed=$checks.Count;Passed=$passed;Failure=$failure;SyntheticRoot=$stage;SyntheticClosureRoots=@($closureRoots);ExpectedZipSha256=$ExpectedZipSha256;NetworkMutationCommands=0;NativeRepairCertified=$false;UacCertified=$false;UnlockAuthorized=$false;Checks=@($checks.ToArray())}
 $desktop=[Environment]::GetFolderPath('DesktopDirectory');if(-not [IO.Directory]::Exists($desktop)){throw 'Desktop unavailable'}
 $report=Join-Path $desktop ('NRA_WindowsDeployment_'+[guid]::NewGuid().ToString('N')+'.json');$bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $data -Depth 8));$f=[IO.FileStream]::new($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 Write-Host ('REPORT='+$report);Write-Host ('SHA256='+(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash);Write-Host ('EXPECTED='+$expectedCount+' EXECUTED='+$checks.Count+' PASS='+$passed);Write-Host ('SYNTHETIC_ROOT='+$stage)
 if($failure -or $passed -ne $expectedCount -or (($checks.Name -join '|') -cne ($expectedNames -join '|'))){throw 'Protected deployment lab not passed'}
}
Invoke-NraDeploymentLab -ZipPath $ZipPath -ExpectedZipSha256 $ExpectedZipSha256 -SnapshotConfirmed ([bool]$SnapshotConfirmed)
