# Native Windows laboratory storage. No automatic unlocking, even on successful review.
Set-StrictMode -Version Latest
function Assert-StandaloneWindows {
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 $p=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator required'}
}
function New-StandaloneAcl {
 $a=[Security.AccessControl.DirectorySecurity]::new();$a.SetAccessRuleProtection($true,$false)
 $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$a.SetOwner($admin)
 foreach($sid in @('S-1-5-32-544','S-1-5-18')){
  $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow');$a.AddAccessRule($rule)
 }
 $a
}
function Assert-StandaloneRoot([string]$Path){
 $d=[IO.DirectoryInfo]::new($Path);while($null -ne $d){$attrs=[IO.File]::GetAttributes($d.FullName);if(($attrs -band [IO.FileAttributes]::ReparsePoint) -or -not ($attrs -band [IO.FileAttributes]::Directory)){throw 'Unsafe protected directory'};$d=$d.Parent}
 $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
 if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18')){throw 'Unsafe root ownership or inheritance'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rules.Count -ne 2){throw 'Unexpected root ACL'}
 $seen=@{};foreach($r in $rules){$sid=$r.IdentityReference.Value;if($sid -notin @('S-1-5-32-544','S-1-5-18') -or $seen.ContainsKey($sid) -or $r.IsInherited -or $r.AccessControlType -ne 'Allow' -or $r.FileSystemRights -ne 'FullControl' -or [int]$r.InheritanceFlags -ne 3 -or $r.PropagationFlags -ne 'None'){throw 'Unexpected root ACE'};$seen[$sid]=$true}
}
# Validate caller-supplied identity before using any caller-supplied path.
function Assert-StandaloneSessionIdentity($Session,[string]$ExpectedRoot){
 if($null -eq $Session -or $Session.Id -isnot [string] -or $Session.Id -cnotmatch '\A[0-9a-f]{32}\z'){throw 'Invalid session identity'}
 if($Session.Next -isnot [int] -or $Session.Next -lt 1 -or $Session.Next -gt 999){throw 'Invalid session sequence'}
 if($Session.Root -isnot [string] -or $Session.Path -isnot [string]){throw 'Invalid session paths'}
 $expected=[IO.Path]::GetFullPath($ExpectedRoot)
 $path=Join-Path $expected ('Session_'+$Session.Id)
 # Require canonical literal paths; do not normalize a caller's traversal into an allowed path.
 if($Session.Root -cne $expected -or $Session.Path -cne $path){throw 'Session path mismatch'}
}
function Read-StandaloneLockIdentity([string]$Path){
 $attrs=[IO.File]::GetAttributes($Path)
 if($attrs -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe lock'}
 $f=[IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{Read-StandaloneLockStream $f}finally{$f.Dispose()}
}
function Read-StandaloneLockStream($f){
  # A verified handle may be read again; never rely on the caller's current offset.
  if(-not $f.CanRead -or -not $f.CanSeek){throw 'Unreadable or non-seekable lock'}
  if($f.Length -ne 32){throw 'Invalid lock length'}
  [void]$f.Seek(0,[IO.SeekOrigin]::Begin)
  $b=[byte[]]::new(32);$offset=0
  while($offset -lt $b.Length){$n=$f.Read($b,$offset,$b.Length-$offset);if($n -le 0){throw 'Incomplete lock'};$offset+=$n}
  if($f.ReadByte() -ne -1){throw 'Invalid lock length'}
  foreach($v in $b){if(-not (($v -ge 48 -and $v -le 57) -or ($v -ge 97 -and $v -le 102))){throw 'Invalid lock identity'}}
  return [Text.Encoding]::ASCII.GetString($b)
}
function Open-StandaloneSessionLock($Session){
 Assert-StandaloneWindows
 $base=[Environment]::GetFolderPath('CommonApplicationData');if([string]::IsNullOrWhiteSpace($base)){throw 'ProgramData unavailable'}
 Open-StandaloneSessionLockAtRoot $Session (Join-Path $base 'NetworkRepairAssistant.Secure.Lab')
}
function Assert-StandaloneLockAcl([string]$lock){
 # Verify the lock itself, not just its containing directory. Reject any unexpected ACE.
 $attrs=[IO.File]::GetAttributes($lock);if($attrs -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe lock'}
 $acl=Get-Acl -LiteralPath $lock -ErrorAction Stop
 if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18')){throw 'Unsafe lock owner or inheritance'}
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rules.Count -ne 2){throw 'Unexpected lock ACL'}
 $seen=@{};foreach($rule in $rules){$sid=$rule.IdentityReference.Value;if($sid -notin @('S-1-5-32-544','S-1-5-18') -or $seen.ContainsKey($sid) -or $rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl' -or $rule.InheritanceFlags -ne 'None' -or $rule.PropagationFlags -ne 'None'){throw 'Unexpected lock ACE'};$seen[$sid]=$true}
}
function Open-StandaloneSessionLockAtRoot($Session,[string]$ExpectedRoot,[switch]$ArchiveHandle){
 Assert-StandaloneWindows
 Assert-StandaloneSessionIdentity $Session $ExpectedRoot
 Assert-StandaloneRoot $Session.Root;Assert-StandaloneRoot $Session.Path
 $lock=Join-Path $Session.Root 'Active.session'
 Assert-StandaloneLockAcl $lock
 # ArchiveHandle is private, synthetic-only. Allow the same-directory rename, not concurrent readers/writers.
 $share=[IO.FileShare]::None
 if($ArchiveHandle){Assert-StandaloneSyntheticClosureRoot $ExpectedRoot;$share=[IO.FileShare]::Delete}
 $f=[IO.FileStream]::new($lock,[IO.FileMode]::Open,[IO.FileAccess]::Read,$share)
 try{if((Read-StandaloneLockStream $f) -cne $Session.Id){throw 'Session mismatch'};return $f}catch{$f.Dispose();throw}
}
function Assert-StandaloneSession($Session){$lock=Open-StandaloneSessionLock $Session;try{}finally{$lock.Dispose()}}
# Check the sequence against disk while the exclusive lock handle is held.
# This is an append guard, not an independent verification or unlock decision.
function Assert-StandaloneRecordJson([string]$Json){
 # The journal has exactly five scalar fields. Validate lexical form before the PS JSON parser,
 # which can silently collapse duplicate keys (including case variants).
 $pattern='\G[ \t\r\n]*"(?<key>Sequence|UTC|Session|Event|Detail)"[ \t\r\n]*:[ \t\r\n]*(?<val>"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|[0-9]{1,3})[ \t\r\n]*(?<sep>[,}])'
 $rx=[regex]::new($pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[timespan]::FromSeconds(2))
 $head=[regex]::Match($Json,'\A[ \t\r\n]*\{')
 if(-not $head.Success){throw 'Journal object required'}
 $at=$head.Length;$keys=@{};$ended=$false
 while($keys.Count -lt 5){
  $m=$rx.Match($Json,$at);if(-not $m.Success -or $m.Index -ne $at){throw 'Invalid journal JSON syntax'}
  $key=$m.Groups['key'].Value;$val=$m.Groups['val'].Value
  if($keys.ContainsKey($key)){throw 'Duplicate journal key'}
  if(($key -ceq 'Sequence') -eq $val.StartsWith('"')){throw 'Wrong journal value type'}
  if($key -ceq 'Sequence' -and $val -cnotmatch '\A[1-9][0-9]{0,2}\z'){throw 'Invalid sequence token'}
  if($key -ceq 'UTC' -and $val -cnotmatch '\A"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z"\z'){throw 'Invalid UTC token'}
  $keys[$key]=$val;$at=$m.Index+$m.Length
  if($m.Groups['sep'].Value -ceq '}'){$ended=$true;break}
 }
 if(-not $ended -or $keys.Count -ne 5 -or $Json.Substring($at) -cnotmatch '\A[ \t\r\n]*\z'){throw 'Journal fields invalid'}
 $date=[datetimeoffset]::MinValue
 if(-not [datetimeoffset]::TryParseExact($keys['UTC'].Trim('"'),'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)){throw 'Invalid journal time'}
 return $date
}
function Assert-StandaloneAppend($Session,[string]$Event,[string]$Detail,[switch]$InspectNoIntentTerminal,[switch]$InspectOperationalArchive){
 if($Session.Mode -cnotin @('DNS','DHCP')){throw 'Invalid session mode'}
 $records=@{};$count=0;$observationCount=0
 $observations=@('Before.json','After.json');if($Session.Mode -ceq 'DNS'){$observations+=@('BeforeDns.json','AfterDns.json')}
 foreach($path in [IO.Directory]::EnumerateFileSystemEntries($Session.Path)){
  $count++;if($count -gt 16){throw 'Too many session members'}
  $attrs=[IO.File]::GetAttributes($path);if($attrs -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe session member'}
  $name=[IO.Path]::GetFileName($path)
  if($name -cin $observations){$observationCount++;continue}
  if($name -cnotmatch '\A([0-9]{3})_([A-Z_]+)\.json\z'){throw 'Unknown session member'}
  $seq=[int]$Matches[1];$ev=$Matches[2];if($seq -lt 1 -or $records.ContainsKey($seq)){throw 'Duplicate or invalid persisted sequence'}
  $f=[IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   if($f.Length -le 0 -or $f.Length -gt 65536){throw 'Invalid journal size'}
   $bytes=[byte[]]::new([int]$f.Length);$offset=0
   while($offset -lt $bytes.Length){$n=$f.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'Truncated journal'};$offset+=$n}
   if($f.ReadByte() -ne -1){throw 'Journal changed'}
  }finally{$f.Dispose()}
  $json=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
  $date=Assert-StandaloneRecordJson $json
  $record=ConvertFrom-Json -InputObject $json -ErrorAction Stop
  if($null -eq $record -or $record -is [array] -or @($record.PSObject.Properties).Count -ne 5){throw 'Journal fields invalid'}
  foreach($field in @('Sequence','UTC','Session','Event','Detail')){if($field -cnotin @($record.PSObject.Properties.Name)){throw 'Journal field missing or case mismatch'}}
  if(($record.Sequence -isnot [int] -and $record.Sequence -isnot [long]) -or $record.Sequence -ne $seq -or $record.Event -isnot [string] -or $record.Event -cne $ev -or $record.Session -isnot [string] -or $record.Session -cne $Session.Id -or $record.Detail -isnot [string]){throw 'Journal identity mismatch'}
  if([Text.Encoding]::UTF8.GetByteCount($record.Detail) -gt 16000){throw 'Persisted journal detail too large'}
  $records[$seq]=[pscustomobject]@{Event=$ev;Detail=$record.Detail;Time=$date}
 }
 if($Session.Next -ne ($records.Count+1)){throw 'Stale session sequence'}
 $history=@();$last=[datetimeoffset]::MinValue
 for($i=1;$i -le $records.Count;$i++){
  if(-not $records.ContainsKey($i)){throw 'Missing journal sequence'}
  $record=$records[$i];if($record.Time -lt $last -or $record.Time -gt [datetimeoffset]::UtcNow){throw 'Journal time out of order'};$last=$record.Time
  $history+=@($record.Event)
 }
 $prepared=$Session.Mode+' laboratory only; no automatic recovery'
 if(($history.Count -eq 0 -and $Detail -cne $prepared) -or ($history.Count -gt 0 -and $records[1].Detail -cne $prepared)){throw 'Invalid prepared mode'}
 if($InspectNoIntentTerminal){
  # A terminal before INTENT is the only archive candidate; even a stray observation blocks.
  $noIntent=@('PREPARED,BLOCKED','PREPARED,CANCELLED','PREPARED,AUTHORIZED,BLOCKED','PREPARED,AUTHORIZED,CANCELLED')
  if(($history -join ',') -cnotin $noIntent -or $observationCount -ne 0){throw 'No-intent terminal archive refused'}
  if($InspectOperationalArchive){
   if($history.Count -eq 3 -and $records[2].Detail -cnotmatch ('\ARestoreId=[1-9][0-9]*; Description=NRA_'+$Session.Mode+'_LAB_[0-9a-f]{32}\z')){throw 'Operational authorization detail invalid'}
   if($history[-1] -ceq 'CANCELLED' -and $records[$history.Count].Detail -cne ''){throw 'Operational cancellation detail invalid'}
  }
  return
 }
 $prefix=(@($history)+@($Event)) -join ',' 
 $terminals=@('PREPARED,BLOCKED','PREPARED,CANCELLED','PREPARED,AUTHORIZED,BLOCKED','PREPARED,AUTHORIZED,CANCELLED','PREPARED,AUTHORIZED,INTENT,COMMAND_FAILED,STOP_PARTIAL','PREPARED,AUTHORIZED,INTENT,COMMAND_OK,POST_UNCONFIRMED,STOP_PARTIAL')
 if($Session.Mode -ceq 'DNS'){$terminals+=@('PREPARED,AUTHORIZED,INTENT,COMMAND_OK,POST_VERIFIED,COMMIT')}
 else{$terminals+=@('PREPARED,AUTHORIZED,INTENT,COMMAND_OK,POST_PROFILE_CAPTURED','PREPARED,AUTHORIZED,INTENT,COMMAND_REBOOT,PENDING_REBOOT')}
 if(-not @($terminals|Where-Object {$_ -ceq $prefix -or $_.StartsWith($prefix+',',[StringComparison]::Ordinal)}).Count){throw 'Invalid journal transition'}
 if([Text.Encoding]::UTF8.GetByteCount($Detail) -gt 16000){throw 'Journal detail too large'}
}
function Write-StandaloneNewFile([string]$Path,[string]$Text){
 $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($Text)
 $f=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
 try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function New-StandaloneProtectedFile([string]$Path,[byte[]]$Bytes){
 Assert-StandaloneWindows
 if($null -eq $Bytes -or $Bytes.Length -lt 1 -or $Bytes.Length -gt 2097152){throw 'Protected file size invalid'}
 # .NET Framework overload sets the DACL and owner at creation, not after a writable window.
 $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetAccessRuleProtection($true,$false)
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 foreach($sid in @('S-1-5-32-544','S-1-5-18')){
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
 }
 $f=[IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough,$acl)
 try{$f.Write($Bytes,0,$Bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function New-StandaloneLockFile([string]$Path,[string]$Id){
 if($Id -cnotmatch '\A[0-9a-f]{32}\z'){throw 'Invalid lock identity'}
 New-StandaloneProtectedFile $Path ([Text.Encoding]::ASCII.GetBytes($Id))
}
# A bounded inventory of historical lock/session pairs. No file is moved or removed.
function Get-StandaloneOperationalHistoryShape([string]$Root,[string]$ClaimedId='', [switch]$Closing){
 if($Closing -and $ClaimedId -ceq ''){throw 'Closing identity required'}
 if($ClaimedId -cne '' -and $ClaimedId -cnotmatch '\A[0-9a-f]{32}\z'){throw 'Invalid claimed identity'}
 $sessions=@{};$archives=@{};$active=$false;$count=0
 foreach($path in [IO.Directory]::EnumerateFileSystemEntries($Root)){
  $count++;if($count -gt 64){throw 'Too many historical members'}
  $name=[IO.Path]::GetFileName($path);$attrs=[IO.File]::GetAttributes($path)
  if($attrs -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe historical member'}
  if($name -ceq 'Active.session'){if($active -or ($attrs -band [IO.FileAttributes]::Directory)){throw 'Invalid active lock'};$active=$true;continue}
  if($name -cmatch '\ASession_([0-9a-f]{32})\z' -and ($attrs -band [IO.FileAttributes]::Directory)){$sessions[$Matches[1]]=$true;continue}
  if($name -cmatch '\AClosed\.([0-9a-f]{32})\.session\z' -and -not ($attrs -band [IO.FileAttributes]::Directory)){$archives[$Matches[1]]=$true;continue}
  throw 'Unexpected historical member'
 }
 if($count -gt $(if($Closing){64}elseif($ClaimedId -ceq ''){62}else{63})){throw 'Historical root capacity exhausted'}
 if($active -ne ($ClaimedId -cne '')){throw 'Active lock state inconsistent'}
 if($Closing){
  if(-not $sessions.ContainsKey($ClaimedId) -or $archives.ContainsKey($ClaimedId)){throw 'Closing identity inconsistent'}
  $sessions.Remove($ClaimedId)
 }elseif($ClaimedId -cne '' -and ($sessions.ContainsKey($ClaimedId) -or $archives.ContainsKey($ClaimedId))){throw 'Claimed identity already present'}
 if($sessions.Count -ne $archives.Count){throw 'Unpaired historical member'}
 foreach($id in $sessions.Keys){if(-not $archives.ContainsKey($id)){throw 'Unpaired historical member'}}
 @($archives.Keys | Sort-Object -CaseSensitive)
}
function Assert-StandaloneOperationalHistory([string]$Root,[string]$ClaimedId=''){
 Assert-StandaloneWindows
 $base=[Environment]::GetFolderPath('CommonApplicationData')
 if([string]::IsNullOrWhiteSpace($base) -or $Root -cne (Join-Path $base 'NetworkRepairAssistant.Secure.Lab')){throw 'Operational root required'}
 Assert-StandaloneHistoryAtRoot $Root $ClaimedId
}
# Private read-only history verifier used by the operational preflight and isolated smoke test.
function Assert-StandaloneHistoryAtRoot([string]$Root,[string]$ClaimedId='', $ClosingHandle=$null){
 Assert-StandaloneWindows
 Assert-StandaloneRoot $Root
 $closing=$null -ne $ClosingHandle
 $ids=@(Get-StandaloneOperationalHistoryShape $Root $ClaimedId -Closing:$closing)
 if($ClaimedId -cne ''){
  $lock=Join-Path $Root 'Active.session'
  if($closing){Assert-StandaloneSyntheticClosureRoot $Root;$actual=Read-StandaloneLockStream $ClosingHandle}else{Assert-StandaloneLockAcl $lock;$actual=Read-StandaloneLockIdentity $lock}
  if($actual -cne $ClaimedId){throw 'Claimed lock mismatch'}
 }
 foreach($id in $ids){
  $archive=Join-Path $Root ('Closed.'+$id+'.session');Assert-StandaloneLockAcl $archive
  if((Read-StandaloneLockIdentity $archive) -cne $id){throw 'Historical lock mismatch'}
  $path=Join-Path $Root ('Session_'+$id);Assert-StandaloneRoot $path
  $n=0;foreach($member in [IO.Directory]::EnumerateFileSystemEntries($path)){$n++;if($n -gt 3){throw 'Historical journal not a no-intent terminal'};Assert-StandaloneLockAcl $member}
  if($n -lt 2){throw 'Historical journal incomplete'}
  $valid=0
  foreach($mode in @('DNS','DHCP')){
   $s=[pscustomobject]@{Root=$Root;Path=$path;Id=$id;Next=($n+1);Mode=$mode}
   try{Assert-StandaloneAppend $s '' '' -InspectNoIntentTerminal -InspectOperationalArchive;$valid++}catch{}
  }
  if($valid -ne 1){throw 'Historical journal unverified'}
 }
}
function New-StandaloneLabSession {
 param([ValidateSet('DNS','DHCP')][string]$Mode)
 Assert-StandaloneWindows
 if($Mode -cnotin @('DNS','DHCP')){throw 'Explicit session mode required'}
 $base=[Environment]::GetFolderPath('CommonApplicationData');if([string]::IsNullOrWhiteSpace($base)){throw 'ProgramData unavailable'}
 $d=[IO.DirectoryInfo]::new($base);while($null -ne $d){if([IO.File]::GetAttributes($d.FullName) -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe ancestor'};$d=$d.Parent}
 $root=Join-Path $base 'NetworkRepairAssistant.Secure.Lab'
 if(-not [IO.Directory]::Exists($root)){[void][IO.Directory]::CreateDirectory($root,(New-StandaloneAcl))}
 Assert-StandaloneRoot $root
 # Refuse unknown/orphaned history before claiming the root. Recheck after CreateNew.
 Assert-StandaloneOperationalHistory $root
 $id=[guid]::NewGuid().ToString('N');$lock=Join-Path $root 'Active.session'
 # CreateNew is the exclusion gate; any existing object blocks. Never delete or overwrite.
 New-StandaloneLockFile $lock $id
 Assert-StandaloneOperationalHistory $root $id
 $session=Join-Path $root ('Session_'+$id);[void][IO.Directory]::CreateDirectory($session,(New-StandaloneAcl));Assert-StandaloneRoot $session
 $created=[pscustomobject]@{Root=$root;Path=$session;Id=$id;Next=1;Mode=$Mode};Assert-StandaloneSession $created;$created
}
function Add-StandaloneLabEvent($Session,[ValidateSet('PREPARED','AUTHORIZED','BLOCKED','CANCELLED','INTENT','COMMAND_OK','COMMAND_FAILED','POST_VERIFIED','POST_UNCONFIRMED','STOP_PARTIAL','COMMIT','COMMAND_REBOOT','PENDING_REBOOT','POST_PROFILE_CAPTURED')][string]$Event,[string]$Detail=''){
 $base=[Environment]::GetFolderPath('CommonApplicationData');if([string]::IsNullOrWhiteSpace($base)){throw 'ProgramData unavailable'}
 Add-StandaloneEventAtRoot $Session $Event $Detail (Join-Path $base 'NetworkRepairAssistant.Secure.Lab')
}
function Add-StandaloneEventAtRoot($Session,[string]$Event,[string]$Detail,[string]$ExpectedRoot){
 $lock=Open-StandaloneSessionLockAtRoot $Session $ExpectedRoot
 try{
 Assert-StandaloneAppend $Session $Event $Detail
 # Existing records must retain their protected ACL; preflight remains fail-closed.
 foreach($member in [IO.Directory]::EnumerateFileSystemEntries($Session.Path)){
  if([IO.Path]::GetFileName($member) -cmatch '\A[0-9]{3}_[A-Z_]+\.json\z'){Assert-StandaloneLockAcl $member}
 }
 $record=[ordered]@{Sequence=$Session.Next;UTC=[DateTime]::UtcNow.ToString('o');Session=$Session.Id;Event=$Event;Detail=$Detail}
 $recordPath=Join-Path $Session.Path ('{0:000}_{1}.json' -f $Session.Next,$Event)
 New-StandaloneProtectedFile $recordPath ([Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $record -Compress)))
 Assert-StandaloneLockAcl $recordPath
 $Session.Next++
 }finally{$lock.Dispose()}
}
# Private synthetic-only closure candidate. A native test is required before any operational design.
# Retain the journal and the original lock bytes, and never authorize repair/retry.
function Assert-StandaloneSyntheticClosureRoot([string]$Root){
 $base=[Environment]::GetFolderPath('CommonApplicationData')
 if([string]::IsNullOrWhiteSpace($base) -or [string]::IsNullOrWhiteSpace($Root)){throw 'Synthetic closure root required'}
 $name=[IO.Path]::GetFileName($Root)
 if($name -cnotmatch '\ANRA\.SessionClosure\.Smoke\.[0-9a-f]{32}\z' -or $Root -cne (Join-Path $base $name)){throw 'Synthetic closure root required'}
}
function Assert-StandaloneClosureMembers($Session){
 # This first candidate supports only a fresh isolated root, not accumulated operational archives.
 $expected=@('Active.session',('Session_'+$Session.Id))
 $seen=@()
 foreach($path in [IO.Directory]::EnumerateFileSystemEntries($Session.Root)){
  $name=[IO.Path]::GetFileName($path)
  if($name -cnotin $expected -or $name -cin $seen){throw 'Unexpected closure root member'}
  $seen+=@($name)
 }
 if($seen.Count -ne 2){throw 'Incomplete closure root'}
}
function Complete-StandaloneSyntheticNoIntent($Session,[string]$ExpectedRoot){
 Assert-StandaloneWindows
 Assert-StandaloneSyntheticClosureRoot $ExpectedRoot
 $handle=Open-StandaloneSessionLockAtRoot $Session $ExpectedRoot -ArchiveHandle
 $archived=Join-Path $ExpectedRoot ('Closed.'+$Session.Id+'.session')
 $active=Join-Path $ExpectedRoot 'Active.session'
 try{
  Assert-StandaloneClosureMembers $Session
  Assert-StandaloneAppend $Session '' '' -InspectNoIntentTerminal
  foreach($member in [IO.Directory]::EnumerateFileSystemEntries($Session.Path)){Assert-StandaloneLockAcl $member}
  # Same-directory no-overwrite rename. Keep the handle open across the rename. No delete/retry.
  [IO.File]::Move($active,$archived)
 }finally{$handle.Dispose()}
 # This is evidence, not an unlock grant. A failed post-check must never try to recreate the lock.
 if(Test-Path -LiteralPath $active){throw 'Unexpected active lock after synthetic archive'}
 Assert-StandaloneLockAcl $archived
 if((Read-StandaloneLockIdentity $archived) -cne $Session.Id){throw 'Archived lock mismatch'}
 Assert-StandaloneAppend $Session '' '' -InspectNoIntentTerminal
 [pscustomobject]@{Status='SYNTHETIC_NO_INTENT_ARCHIVED';Archive=$archived;UnlockAuthorized=$false;RepairCertified=$false;RetryAuthorized=$false}
}
# Candidate repeat closure: only a protected synthetic root; never the operational root.
function Complete-StandaloneSyntheticHistoryNoIntent($Session,[string]$ExpectedRoot){
 Assert-StandaloneWindows;Assert-StandaloneSyntheticClosureRoot $ExpectedRoot
 $handle=Open-StandaloneSessionLockAtRoot $Session $ExpectedRoot -ArchiveHandle
 $archived=Join-Path $ExpectedRoot ('Closed.'+$Session.Id+'.session');$active=Join-Path $ExpectedRoot 'Active.session'
 try{
  Assert-StandaloneHistoryAtRoot $ExpectedRoot $Session.Id $handle
  Assert-StandaloneAppend $Session '' '' -InspectNoIntentTerminal -InspectOperationalArchive
  foreach($member in [IO.Directory]::EnumerateFileSystemEntries($Session.Path)){Assert-StandaloneLockAcl $member}
  [IO.File]::Move($active,$archived)
 }finally{$handle.Dispose()}
 # No claim/retry authorization. Do not repair or undo a partially observed rename.
 Assert-StandaloneLockAcl $archived
 if((Read-StandaloneLockIdentity $archived) -cne $Session.Id){throw 'Archived lock mismatch'}
 Assert-StandaloneAppend $Session '' '' -InspectNoIntentTerminal -InspectOperationalArchive
 [pscustomobject]@{Status='SYNTHETIC_HISTORY_ARCHIVED';Archive=$archived;UnlockAuthorized=$false;RepairCertified=$false;RetryAuthorized=$false}
}
function Save-StandaloneLabObservation($Session,[ValidateSet('BeforeDns','AfterDns')][string]$Name,$Observation){
 $lock=Open-StandaloneSessionLock $Session
 try{
 if($Session.Mode -cne 'DNS'){throw 'DNS observation requires DNS session'}
 $path=Join-Path $Session.Path ($Name+'.json')
 New-StandaloneProtectedFile $path ([Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $Observation -Depth 12 -Compress)))
 Assert-StandaloneLockAcl $path
 (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
 }finally{$lock.Dispose()}
}
Export-ModuleMember -Function Assert-StandaloneWindows,New-StandaloneLabSession,Add-StandaloneLabEvent,Save-StandaloneLabObservation
