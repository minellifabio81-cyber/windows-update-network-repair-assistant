$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/StandaloneDnsAssessment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Integration/StandaloneSession.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
function Fixture {
 $t=[pscustomobject]@{Status='CANDIDATE';Mode='DHCP';IPv4='VALID';Dns=@('192.168.29.2');InterfaceAlias='Ethernet';SourceIPv4='192.168.29.128'}
 $tcp=@(foreach($ip in @('1.1.1.1','8.8.8.8')){[pscustomobject]@{RemoteAddress=$ip;Port=443;InterfaceAlias='Ethernet';SourceAddress='192.168.29.128';TcpTestSucceeded=$true}})
 $dns=@(foreach($n in @('www.microsoft.com.','www.cloudflare.com.')){foreach($m in @('SYSTEM','EXPLICIT')){[pscustomobject]@{Name=$n;Mode=$m;Server=$(if($m -eq 'SYSTEM'){''}else{'192.168.29.2'});Status='ANSWER';Answers=@('93.184.216.34');ErrorId=''}}})
 [pscustomobject]@{T=$t;Tcp=$tcp;Dns=$dns}
}
$cases=@(
 @{Name='healthy';Edit={param($x)};Status='HEALTHY_OBSERVED'},
 @{Name='candidate';Edit={param($x)foreach($i in @(0,2)){$x.Dns[$i].Status='NEGATIVE';$x.Dns[$i].Answers=@();$x.Dns[$i].ErrorId='DNS_ERROR_RCODE_NAME_ERROR'}};Status='CANDIDATE_REVIEW'},
 @{Name='mixed';Edit={param($x)$x.Dns[0].Status='NEGATIVE';$x.Dns[0].Answers=@();$x.Dns[0].ErrorId='DNS_ERROR_RCODE_NAME_ERROR'};Status='BLOCKED'},
 @{Name='static';Edit={param($x)$x.T.Mode='STATIC'};Status='BLOCKED'},
 @{Name='apipa';Edit={param($x)$x.T.IPv4='APIPA'};Status='BLOCKED'},
 @{Name='ambiguous';Edit={param($x)$x.T.Status='AMBIGUOUS'};Status='BLOCKED'},
 @{Name='no_dns';Edit={param($x)$x.T.Dns=@()};Status='BLOCKED'},
 @{Name='multi_dns';Edit={param($x)$x.T.Dns=@('192.168.29.2','1.1.1.1')};Status='BLOCKED'},
 @{Name='invalid_server';Edit={param($x)$x.T.Dns=@('bad')};Status='BLOCKED'},
 @{Name='ipv6_server';Edit={param($x)$x.T.Dns=@('::1')};Status='BLOCKED'},
 @{Name='loopback_server';Edit={param($x)$x.T.Dns=@('127.0.0.1')};Status='BLOCKED'},
 @{Name='tcp_false';Edit={param($x)$x.Tcp[0].TcpTestSucceeded=$false};Status='BLOCKED'},
 @{Name='tcp_string';Edit={param($x)$x.Tcp[0].TcpTestSucceeded='True'};Status='BLOCKED'},
 @{Name='tcp_source';Edit={param($x)$x.Tcp[0].SourceAddress='192.168.29.129'};Status='BLOCKED'},
 @{Name='tcp_alias';Edit={param($x)$x.Tcp[0].InterfaceAlias='Other'};Status='BLOCKED'},
 @{Name='tcp_port';Edit={param($x)$x.Tcp[0].Port=80};Status='BLOCKED'},
 @{Name='tcp_duplicate';Edit={param($x)$x.Tcp[0].RemoteAddress='8.8.8.8'};Status='BLOCKED'},
 @{Name='tcp_missing';Edit={param($x)$x.Tcp=@($x.Tcp[0])};Status='BLOCKED'},
 @{Name='dns_missing';Edit={param($x)$x.Dns=@($x.Dns[0])};Status='BLOCKED'},
 @{Name='dns_duplicate';Edit={param($x)$x.Dns[1].Mode='SYSTEM'};Status='BLOCKED'},
 @{Name='dns_server_wrong';Edit={param($x)$x.Dns[1].Server='8.8.8.8'};Status='BLOCKED'},
 @{Name='dns_explicit_fail';Edit={param($x)$x.Dns[1].Status='NEGATIVE'};Status='BLOCKED'},
 @{Name='dns_unknown';Edit={param($x)$x.Dns[0].Status='UNKNOWN'};Status='BLOCKED'},
 @{Name='empty_explicit';Edit={param($x)$x.Dns[1].Answers=@()};Status='BLOCKED'},
 @{Name='empty_system';Edit={param($x)$x.Dns[0].Answers=@()};Status='BLOCKED'},
 @{Name='invalid_answer';Edit={param($x)$x.Dns[1].Answers=@('bad')};Status='BLOCKED'},
 @{Name='loopback_answer';Edit={param($x)$x.Dns[0].Answers=@('127.0.0.1')};Status='BLOCKED'},
 @{Name='zero_answer';Edit={param($x)$x.Dns[0].Answers=@('0.0.0.0')};Status='BLOCKED'},
 @{Name='ipv6_answer';Edit={param($x)$x.Dns[0].Answers=@('::1')};Status='BLOCKED'},
 @{Name='noncanonical_answer';Edit={param($x)$x.Dns[0].Answers=@('127.1')};Status='BLOCKED'},
 @{Name='scalar_answer';Edit={param($x)$x.Dns[0].Answers='93.184.216.34'};Status='BLOCKED'},
 @{Name='positive_error';Edit={param($x)$x.Dns[0].ErrorId='DNS_INFO_NO_RECORDS'};Status='BLOCKED'},
 @{Name='negative_answers';Edit={param($x)$x.Dns[0].Status='NEGATIVE';$x.Dns[0].ErrorId='DNS_INFO_NO_RECORDS'};Status='BLOCKED'},
 @{Name='negative_no_error';Edit={param($x)$x.Dns[0].Status='NEGATIVE';$x.Dns[0].Answers=@()};Status='BLOCKED'},
 @{Name='negative_timeout';Edit={param($x)$x.Dns[0].Status='NEGATIVE';$x.Dns[0].Answers=@();$x.Dns[0].ErrorId='TIMEOUT'};Status='BLOCKED'},
 @{Name='dns_system_explicit';Edit={param($x)$x.Dns[0].Server='192.168.29.2'};Status='BLOCKED'}
)
foreach($c in $cases){$x=Fixture;& $c.Edit $x;$r=Get-StandaloneDnsAssessment $x.T $x.Tcp $x.Dns;Check ($c.Name+'_status') $r.Status $c.Status;Check ($c.Name+'_no_auth') $r.RepairAuthorized $false;Check ($c.Name+'_no_mutation') $r.MutationCommands 0}
# Test the actual exclusive writer, without Windows protected storage or native action.
$m=Get-Module StandaloneSession
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('nra-test-'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($tmp)
try{
 $file=Join-Path $tmp 'Active.session';& $m {param($path)Write-StandaloneNewFile $path 'abc'} $file
 Check 'writer_content' ([IO.File]::ReadAllText($file)) 'abc'
 $blocked=$false;try{& $m {param($path)Write-StandaloneNewFile $path 'other'} $file}catch{$blocked=$true}
 Check 'exclusive_create' $blocked $true;Check 'no_overwrite' ([IO.File]::ReadAllText($file)) 'abc'
 $blocked=$false;if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){try{New-StandaloneLabSession}catch{$blocked=$true}}else{$blocked=$true}
 Check 'non_windows_guard' $blocked $true
}finally{[IO.Directory]::Delete($tmp,$true)}
# Session identity and byte-exact lock tests run on temporary files only, not Windows ACLs.
$m=Import-Module (Join-Path $PSScriptRoot '../Integration/StandaloneSession.psm1') -Force -PassThru
$temp=Join-Path ([IO.Path]::GetTempPath()) ('nra-lock-test-'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($temp)
try{
 $id='0123456789abcdef0123456789abcdef';$lock=Join-Path $temp 'Active.session'
 function IdentityResult($s){try{& $m {param($s,$root) Assert-StandaloneSessionIdentity $s $root} $s $temp;'OK'}catch{'BLOCKED'}}
 function LockResult{try{& $m {param($p) Read-StandaloneLockIdentity $p} $lock}catch{'BLOCKED'}}
 $good=@{Id=$id;Root=$temp;Path=(Join-Path $temp ('Session_'+$id));Next=1}
 Check 'session_identity_valid' (IdentityResult $good) 'OK'
 foreach($case in @('wrong_id','upper_id','wrong_root','wrong_path','traversal','zero_sequence','string_sequence','large_sequence')){
  $bad=$good.Clone()
  switch($case){wrong_id {$bad.Id='x'} upper_id {$bad.Id=$id.ToUpperInvariant()} wrong_root {$bad.Root=$temp+'x'} wrong_path {$bad.Path=$temp} traversal {$bad.Path=Join-Path $temp ('sub/../Session_'+$id)} zero_sequence {$bad.Next=0} string_sequence {$bad.Next='1'} large_sequence {$bad.Next=1000}}
  Check ('session_'+$case) (IdentityResult $bad) 'BLOCKED'
 }
 foreach($case in @('valid','short','long','uppercase','whitespace','bom','large')){
  $text=switch($case){valid {$id} short {$id.Substring(1)} long {$id+'a'} uppercase {$id.ToUpperInvariant()} whitespace {$id.Substring(1)+' '} bom {([string][char]0xfeff)+$id} large {'a'*1000000}}
  [IO.File]::WriteAllText($lock,$text,[Text.UTF8Encoding]::new($false))
  Check ('lock_'+$case) (LockResult) $(if($case -eq 'valid'){$id}else{'BLOCKED'})
 }
 # Reproduce the native lab's repeated read on the very same exclusive handle.
 [IO.File]::WriteAllText($lock,$id,[Text.Encoding]::ASCII)
 $handle=[IO.FileStream]::new($lock,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
 function StreamResult($h){try{& $m {param($h)Read-StandaloneLockStream $h} $h}catch{'BLOCKED'}}
 try{
  Check 'lock_stream_first' (StreamResult $handle) $id
  Check 'lock_stream_repeat' (StreamResult $handle) $id
  $handle.Position=11
  Check 'lock_stream_nonzero_offset' (StreamResult $handle) $id
 }finally{$handle.Dispose()}
 [IO.File]::WriteAllText($lock,($id.Substring(1)+'G'),[Text.Encoding]::ASCII)
 $handle=[IO.FileStream]::new($lock,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
 try{$handle.Position=32;Check 'lock_stream_invalid_at_eof' (StreamResult $handle) 'BLOCKED'}finally{$handle.Dispose()}
 [IO.File]::Delete($lock);[void][IO.Directory]::CreateDirectory($lock);Check 'lock_directory' (LockResult) 'BLOCKED'
}finally{[IO.Directory]::Delete($temp,$true)}
# The exact persisted-history append guard on temporary files; no ACL/native operation.
$temp=Join-Path ([IO.Path]::GetTempPath()) ('nra-append-test-'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($temp)
try{
 $id='0123456789abcdef0123456789abcdef'
 function AppendResult($s,$ev,$detail=''){try{& $m {param($s,$ev,$detail) Assert-StandaloneAppend $s $ev $detail} $s $ev $detail;'OK'}catch{'BLOCKED'}}
 function FixtureEvent($s,[int]$seq,[string]$ev,[string]$detail='', [string]$identity=$s.Id,[string]$time=([DateTime]::UtcNow.AddMinutes(-1).ToString('o'))){
  $record=[ordered]@{Sequence=$seq;UTC=$time;Session=$identity;Event=$ev;Detail=$detail}
  [IO.File]::WriteAllText((Join-Path $s.Path ('{0:000}_{1}.json' -f $seq,$ev)),(ConvertTo-Json -InputObject $record -Compress),[Text.UTF8Encoding]::new($false))
 }
 $cases=@(
  @{N='empty_valid';Mode='DNS';History=@();Ev='PREPARED';Detail='DNS laboratory only; no automatic recovery';Expected='OK'},
  @{N='empty_intent';Mode='DNS';History=@();Ev='INTENT';Expected='BLOCKED'},
  @{N='wrong_prepare';Mode='DNS';History=@();Ev='PREPARED';Detail='DHCP laboratory only; no automatic recovery';Expected='BLOCKED'},
  @{N='prepared_authorized';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Expected='OK'},
  @{N='prepared_intent';Mode='DNS';History=@('PREPARED');Ev='INTENT';Expected='BLOCKED'},
  @{N='prepared_cancel';Mode='DNS';History=@('PREPARED');Ev='CANCELLED';Expected='OK'},
  @{N='stale';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Next=1;Expected='BLOCKED'},
  @{N='duplicate_sequence';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='duplicate';Expected='BLOCKED'},
  @{N='gap';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='gap';Expected='BLOCKED'},
  @{N='foreign_identity';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='identity';Expected='BLOCKED'},
  @{N='bad_json';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='json';Expected='BLOCKED'},
  @{N='array_json';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='array';Expected='BLOCKED'},
  @{N='case_field';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='case';Expected='BLOCKED'},
  @{N='duplicate_key';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='dupkey';Expected='BLOCKED'},
  @{N='escaped_key';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='escapedkey';Expected='BLOCKED'},
  @{N='comment';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='comment';Expected='BLOCKED'},
  @{N='trailing_comma';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='trailing';Expected='BLOCKED'},
  @{N='invalid_date';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='badtime';Expected='BLOCKED'},
  @{N='escaped_detail';Mode='DNS';History=@('PREPARED','AUTHORIZED');Ev='INTENT';Edit='escapedval';Expected='OK'},
  @{N='future_time';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='future';Expected='BLOCKED'},
  @{N='large_record';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='large';Expected='BLOCKED'},
  @{N='extra_directory';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='dir';Expected='BLOCKED'},
  @{N='extra_member';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Edit='extra';Expected='BLOCKED'},
  @{N='terminal';Mode='DNS';History=@('PREPARED','CANCELLED');Ev='AUTHORIZED';Expected='BLOCKED'},
  @{N='dns_commit';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED');Ev='COMMIT';Expected='OK'},
  @{N='dhcp_commit';Mode='DHCP';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_PROFILE_CAPTURED');Ev='COMMIT';Expected='BLOCKED'},
  @{N='dhcp_reboot';Mode='DHCP';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_REBOOT');Ev='PENDING_REBOOT';Expected='OK'},
  @{N='dns_reboot';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT');Ev='COMMAND_REBOOT';Expected='BLOCKED'},
  @{N='partial';Mode='DHCP';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_FAILED');Ev='STOP_PARTIAL';Expected='OK'},
  @{N='reverse_time';Mode='DNS';History=@('PREPARED','AUTHORIZED');Ev='INTENT';Edit='time';Expected='BLOCKED'},
  @{N='detail_limit';Mode='DNS';History=@('PREPARED');Ev='AUTHORIZED';Detail=('x'*16001);Expected='BLOCKED'},
  @{N='mode_invalid';Mode='OTHER';History=@();Ev='PREPARED';Expected='BLOCKED'}
 )
 foreach($c in $cases){
  $path=Join-Path $temp $c.N;[void][IO.Directory]::CreateDirectory($path)
  $s=@{Id=$id;Path=$path;Mode=$c.Mode;Next=($c.History.Count+1)}
  $seq=0;foreach($ev in $c.History){$seq++;FixtureEvent $s $seq $ev $(if($ev -ceq 'PREPARED'){$c.Mode+' laboratory only; no automatic recovery'}else{''})}
  if($c.ContainsKey('Next')){$s.Next=$c.Next}
  switch($c.Edit){
   duplicate {FixtureEvent $s 1 BLOCKED}
   gap {FixtureEvent $s 3 AUTHORIZED;$s.Next=3}
   identity {FixtureEvent $s 1 PREPARED 'DNS laboratory only; no automatic recovery' ('a'*32)}
   json {[IO.File]::WriteAllText((Join-Path $path '001_PREPARED.json'),'{')}
   array {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,('['+[IO.File]::ReadAllText($file)+']'))}
   case {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,([IO.File]::ReadAllText($file).Replace('"Session"','"session"')))}
   dupkey {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,([IO.File]::ReadAllText($file).Replace('"Sequence":1','"Sequence":2,"Sequence":1')))}
   escapedkey {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,([IO.File]::ReadAllText($file).Replace('"Session"','"S\u0065ssion"')))}
   comment {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,([IO.File]::ReadAllText($file).Replace('"Sequence"','/*comment*/"Sequence"')))}
   trailing {$file=Join-Path $path '001_PREPARED.json';[IO.File]::WriteAllText($file,([IO.File]::ReadAllText($file).TrimEnd('}')+',}'))}
   badtime {FixtureEvent $s 1 PREPARED 'DNS laboratory only; no automatic recovery' $id '2026-99-99T00:00:00.0000000Z'}
   escapedval {FixtureEvent $s 2 AUTHORIZED ('quoted "value" \ path; '+[char]10+'Sequence')}
   future {FixtureEvent $s 1 PREPARED 'DNS laboratory only; no automatic recovery' $id ([DateTime]::UtcNow.AddHours(1).ToString('o'))}
   large {[IO.File]::WriteAllText((Join-Path $path '001_PREPARED.json'),('x'*65537))}
   dir {[void][IO.Directory]::CreateDirectory((Join-Path $path 'Before.json'))}
   extra {[IO.File]::WriteAllText((Join-Path $path 'Other.txt'),'x')}
   time {FixtureEvent $s 2 AUTHORIZED '' $id ([DateTime]::UtcNow.AddHours(-2).ToString('o'))}
  }
  Check ('append_'+$c.N) (AppendResult $s $c.Ev ([string]$c.Detail)) $c.Expected
 }
 # Exercise the exact closure predicate, never Windows ACLs/rename here.
 $closureCases=@(
  @{N='cancel';Mode='DNS';History=@('PREPARED','CANCELLED');Expected='OK'},
  @{N='blocked';Mode='DNS';History=@('PREPARED','BLOCKED');Expected='OK'},
  @{N='authorized_cancel';Mode='DHCP';History=@('PREPARED','AUTHORIZED','CANCELLED');Expected='OK'},
  @{N='authorized_blocked';Mode='DHCP';History=@('PREPARED','AUTHORIZED','BLOCKED');Expected='OK'},
  @{N='prepared';Mode='DNS';History=@('PREPARED');Expected='BLOCKED'},
  @{N='authorized';Mode='DNS';History=@('PREPARED','AUTHORIZED');Expected='BLOCKED'},
  @{N='empty';Mode='DNS';History=@();Expected='BLOCKED'},
  @{N='intent';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT');Expected='BLOCKED'},
  @{N='partial';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_FAILED','STOP_PARTIAL');Expected='BLOCKED'},
  @{N='commit';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');Expected='BLOCKED'},
  @{N='reboot';Mode='DHCP';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_REBOOT','PENDING_REBOOT');Expected='BLOCKED'},
  @{N='profile';Mode='DHCP';History=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_PROFILE_CAPTURED');Expected='BLOCKED'},
  @{N='invalid_sequence';Mode='DNS';History=@('PREPARED','CANCELLED');Edit='stale';Expected='BLOCKED'},
  @{N='stray_observation';Mode='DNS';History=@('PREPARED','CANCELLED');Edit='observation';Expected='BLOCKED'},
  @{N='invalid_after_terminal';Mode='DNS';History=@('PREPARED','CANCELLED','AUTHORIZED');Expected='BLOCKED'},
  @{N='intent_then_cancel';Mode='DNS';History=@('PREPARED','AUTHORIZED','INTENT','CANCELLED');Expected='BLOCKED'},
  @{N='persisted_detail_large';Mode='DNS';History=@('PREPARED','CANCELLED');Edit='detail';Expected='BLOCKED'},
  @{N='wrong_mode';Mode='DNS';History=@('PREPARED','CANCELLED');Edit='mode';Expected='BLOCKED'}
 )
 foreach($c in $closureCases){
  $path=Join-Path $temp ('closure_'+$c.N);[void][IO.Directory]::CreateDirectory($path)
  $s=@{Id=$id;Path=$path;Mode=$c.Mode;Next=($c.History.Count+1)}
  $seq=0;foreach($ev in $c.History){$seq++;FixtureEvent $s $seq $ev $(if($ev -ceq 'PREPARED'){$c.Mode+' laboratory only; no automatic recovery'}else{''})}
  switch($c.Edit){
   stale {$s.Next=1}
   observation {[IO.File]::WriteAllText((Join-Path $path 'BeforeDns.json'),'{}')}
   detail {FixtureEvent $s 2 CANCELLED ('x'*16001)}
   mode {$s.Mode='DHCP'}
  }
  $status=try{& $m {param($s) Assert-StandaloneAppend $s '' '' -InspectNoIntentTerminal} $s;'OK'}catch{'BLOCKED'}
  Check ('closure_'+$c.N) $status $c.Expected
 }
 # Archive-root shape is strict: no extra archive, unrelated file, or missing session.
 $path=Join-Path $temp 'closure_root';[void][IO.Directory]::CreateDirectory($path)
 $s=@{Root=$path;Id=$id}
 [IO.File]::WriteAllText((Join-Path $path 'Active.session'),$id)
 [void][IO.Directory]::CreateDirectory((Join-Path $path ('Session_'+$id)))
 function ClosureMembersResult($s){try{& $m {param($s)Assert-StandaloneClosureMembers $s} $s;'OK'}catch{'BLOCKED'}}
 Check 'closure_root_valid' (ClosureMembersResult $s) 'OK'
 $extra=Join-Path $path ('Closed.'+$id+'.session');[IO.File]::WriteAllText($extra,$id)
 Check 'closure_root_existing_archive' (ClosureMembersResult $s) 'BLOCKED'
 [IO.File]::Delete($extra);[IO.File]::Delete((Join-Path $path 'Active.session'))
 Check 'closure_root_missing_lock' (ClosureMembersResult $s) 'BLOCKED'
 # Operational history preflight tests, with no Windows-specific mutation or ACL claims.
 function ShapeResult($root,$claim='', [bool]$closing=$false){try{$ids=@(& $m {param($r,$c,$cl)Get-StandaloneOperationalHistoryShape $r $c -Closing:$cl} $root $claim $closing);'OK:'+($ids -join ',')}catch{'BLOCKED'}}
 $hroot=Join-Path $temp 'operational_shape';[void][IO.Directory]::CreateDirectory($hroot)
 $id2='b'*32;$id3='c'*32
 Check 'history_empty' (ShapeResult $hroot) 'OK:'
 $archive1=Join-Path $hroot ('Closed.'+$id+'.session');$dir1=Join-Path $hroot ('Session_'+$id)
 [void][IO.Directory]::CreateDirectory($dir1)
 Check 'history_unpaired_session' (ShapeResult $hroot) 'BLOCKED'
 [IO.File]::WriteAllText($archive1,$id)
 Check 'history_one_pair' (ShapeResult $hroot) ('OK:'+$id)
 $archive2=Join-Path $hroot ('Closed.'+$id2+'.session');$dir2=Join-Path $hroot ('Session_'+$id2)
 [IO.File]::WriteAllText($archive2,$id2)
 Check 'history_unpaired_archive' (ShapeResult $hroot) 'BLOCKED'
 [void][IO.Directory]::CreateDirectory($dir2)
 Check 'history_two_pairs' (ShapeResult $hroot) ('OK:'+$id+','+$id2)
 $active=Join-Path $hroot 'Active.session';[IO.File]::WriteAllText($active,$id3)
 Check 'history_active_denied' (ShapeResult $hroot) 'BLOCKED'
 Check 'history_claimed' (ShapeResult $hroot $id3) ('OK:'+$id+','+$id2)
 Check 'history_claim_collision' (ShapeResult $hroot $id) 'BLOCKED'
 Check 'history_closing_requires_folder' (ShapeResult $hroot $id3 $true) 'BLOCKED'
 $dir3=Join-Path $hroot ('Session_'+$id3);[void][IO.Directory]::CreateDirectory($dir3)
 Check 'history_closing_two_pairs' (ShapeResult $hroot $id3 $true) ('OK:'+$id+','+$id2)
 Check 'history_claim_existing_session_denied' (ShapeResult $hroot $id3) 'BLOCKED'
 Check 'history_closing_existing_archive_denied' (ShapeResult $hroot $id $true) 'BLOCKED'
 Check 'history_closing_requires_claim' (ShapeResult $hroot '' $true) 'BLOCKED'
 [IO.Directory]::Delete($dir3)
 Check 'history_invalid_claim' (ShapeResult $hroot 'invalid') 'BLOCKED'
 [IO.File]::Delete($active)
 Check 'history_claim_missing' (ShapeResult $hroot $id3) 'BLOCKED'
 [IO.File]::WriteAllText((Join-Path $hroot 'extra.txt'),'x')
 Check 'history_unknown_file' (ShapeResult $hroot) 'BLOCKED'
 [IO.File]::Delete((Join-Path $hroot 'extra.txt'))
 for($j=1;$j -le 30;$j++){$sid=$j.ToString('x32');[void][IO.Directory]::CreateDirectory((Join-Path $hroot ('Session_'+$sid)));[IO.File]::WriteAllText((Join-Path $hroot ('Closed.'+$sid+'.session')),$sid)}
 Check 'history_capacity_before_claim' (ShapeResult $hroot) 'BLOCKED'
 $path=Join-Path $temp 'operational_details';[void][IO.Directory]::CreateDirectory($path)
 $s=@{Id=$id;Path=$path;Mode='DNS';Next=3}
 FixtureEvent $s 1 PREPARED 'DNS laboratory only; no automatic recovery'
 FixtureEvent $s 2 CANCELLED ''
 function OpArchiveResult($s){try{& $m {param($s)Assert-StandaloneAppend $s '' '' -InspectNoIntentTerminal -InspectOperationalArchive} $s;'OK'}catch{'BLOCKED'}}
 Check 'operational_cancel_valid' (OpArchiveResult $s) 'OK'
 FixtureEvent $s 2 CANCELLED 'synthetic only'
 Check 'operational_synthetic_cancel_denied' (OpArchiveResult $s) 'BLOCKED'
 [IO.File]::Delete((Join-Path $path '002_CANCELLED.json'));FixtureEvent $s 2 AUTHORIZED 'synthetic only';FixtureEvent $s 3 BLOCKED 'guard';$s.Next=4
 Check 'operational_synthetic_authorized_denied' (OpArchiveResult $s) 'BLOCKED'
 FixtureEvent $s 2 AUTHORIZED ('RestoreId=1; Description=NRA_DNS_LAB_'+$id);FixtureEvent $s 3 BLOCKED 'guard'
 Check 'operational_authorized_blocked_valid' (OpArchiveResult $s) 'OK'
 FixtureEvent $s 2 AUTHORIZED ('RestoreId=1; Description=NRA_DHCP_LAB_'+$id);FixtureEvent $s 3 BLOCKED 'guard'
 Check 'operational_authorized_wrong_mode' (OpArchiveResult $s) 'BLOCKED'
}finally{[IO.Directory]::Delete($temp,$true)}
# Structural assertions only; actual privileged Windows execution is NOT tested.
$src=Get-Content -Raw (Join-Path $PSScriptRoot '../Integration/Invoke-StandaloneDnsLab.ps1')
Check 'single_flush_site' ([regex]::Matches($src,'DnsClient\\Clear-DnsClientCache').Count) 1
Check 'intent_before_flush' ($src.IndexOf('Add-StandaloneLabEvent $session INTENT') -lt $src.IndexOf('DnsClient\Clear-DnsClientCache')) $true
Check 'plan_before_session' ($src.IndexOf('if(-not $ExecuteLab)') -lt $src.IndexOf('$session=New-StandaloneLabSession')) $true
Check 'no_unlock' ($src -notmatch 'Remove-Item|File\]::Delete|Directory\]::Delete') $true
$dhcp=Get-Content -Raw (Join-Path $PSScriptRoot '../Integration/Invoke-StandaloneDhcpLab.ps1')
Check 'dhcp_single_native_call' ([regex]::Matches($dhcp,'CimCmdlets\\Invoke-CimMethod').Count) 1
Check 'dhcp_target_only' ($dhcp -match '-InputObject \$instance -MethodName RenewDHCPLease -OperationTimeoutSec 60') $true
Check 'dhcp_plan_before_session' ($dhcp.IndexOf('if(-not $ExecuteLab)') -lt $dhcp.IndexOf('$session=New-StandaloneLabSession')) $true
Check 'dhcp_pause_before_capture' ($dhcp.IndexOf('Server available (SI/NO)') -lt $dhcp.IndexOf('$before=Get-Capture')) $true
Check 'dhcp_intent_before_invocation' ($dhcp.IndexOf('Add-StandaloneLabEvent $session INTENT') -lt $dhcp.IndexOf('$rc=Invoke-TargetRenew')) $true
Check 'dhcp_fresh_after_intent' ($dhcp.IndexOf('Add-StandaloneLabEvent $session INTENT') -lt $dhcp.IndexOf('$last=Get-Capture')) $true
Check 'dhcp_no_release' ($dhcp -notmatch 'ipconfig|ReleaseDHCPLease|netsh') $true
Check 'dhcp_no_unlock' ($dhcp -notmatch 'Remove-Item|File\]::Delete|Directory\]::Delete') $true
Check 'dhcp_no_success_claim' ($dhcp -match 'RepairCertified=False; UnlockAuthorized=False') $true
Check 'dhcp_reboot_review' ($dhcp -match 'STANDALONE_DHCP_PENDING_REBOOT') $true
Check 'dhcp_profile_review' ($dhcp -match 'STANDALONE_DHCP_POST_PROFILE_REVIEW') $true
Check 'dhcp_shared_guard' ($dhcp -match 'StandaloneLabCommon.ps1') $true
$lab=Get-Content -Raw (Join-Path $PSScriptRoot 'Run-WindowsSessionGuardLab.ps1')
Check 'lab_gate_before_import' ($lab.IndexOf('if(-not $SnapshotConfirmed)') -lt $lab.IndexOf('Import-Module')) $true
Check 'lab_isolated_root' ($lab -match 'NRA\.SessionGuard\.Smoke\.' -and $lab -notmatch 'NetworkRepairAssistant\.Secure\.Lab') $true
Check 'lab_no_native_mutations' ($lab -notmatch 'netsh|ipconfig|Clear-DnsClientCache|Invoke-CimMethod|Checkpoint-Computer|Remove-Item|File\]::Delete|Directory\]::Delete') $true
Check 'lab_no_certification' ($lab -match 'NativeRepairCertified=\$false;UacCertified=\$false;UnlockAuthorized=\$false') $true
$sessionModule=Get-Content -Raw (Join-Path $PSScriptRoot '../Integration/StandaloneSession.psm1')
Check 'explicit_lock_dacl_at_create' ($sessionModule -match 'FileSecurity\]::new\(\)' -and $sessionModule -match 'WriteThrough,\$acl\)' -and $sessionModule -match 'New-StandaloneLockFile \$lock \$id') $true
Check 'test_internal_root_not_exported' (@((Get-Module StandaloneSession).ExportedFunctions.Keys | Where-Object {$_ -match 'AtRoot|New-StandaloneLockFile|New-StandaloneProtectedFile|OperationalHistory|Complete-StandaloneSyntheticNoIntent|Assert-StandaloneSyntheticClosureRoot|Assert-StandaloneClosureMembers'}).Count -eq 0) $true
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
