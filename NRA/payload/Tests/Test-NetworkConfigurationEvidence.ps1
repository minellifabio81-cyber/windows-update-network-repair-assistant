$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkConfigurationEvidence.psm1') -Force
$p=0;$f=0
function Check($n,$actual,$expected){if($actual -ceq $expected){$script:p++;Write-Host "PASS $n"}else{$script:f++;Write-Host "FAIL $n expected=$expected actual=$actual"}}
function Throws($n,[scriptblock]$code){$ok=$false;try{& $code|Out-Null}catch{$ok=$true};Check $n $ok $true}
function Sec($r,$n){$r.Sections|Where-Object Name -ceq $n}
$now=[datetime]::SpecifyKind([datetime]'2026-01-01T10:00:30',[DateTimeKind]::Utc)
function Profile {
 $r=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixture.json') -Raw | ConvertFrom-Json
 $r.StartedUTC='2026-01-01T10:00:00Z';$r.FinishedUTC='2026-01-01T10:00:21Z'
 $s=Sec $r IPv4Addresses;$a=$s.Rows|Where-Object InterfaceIndex -eq 14;$a.IPAddress='169.254.5.6';$a.PrefixLength=16;$a.PrefixOrigin=2;$a.SuffixOrigin=4
 $s=Sec $r IPv4Routes;$s.Rows=@($s.Rows|Where-Object {$_.InterfaceIndex -ne 14 -or $_.DestinationPrefix -in @('224.0.0.0/4','255.255.255.255/32')});$s.Count=$s.Rows.Count
 $g=($r.Sections|Where-Object Name -eq Adapters).Rows|Where-Object InterfaceIndex -eq 14|Select-Object -ExpandProperty InterfaceGuid
 $fields=@(foreach($n in @('EnableDHCP','NameServer','DhcpNameServer','IPAddress','SubnetMask','DefaultGateway','DhcpIPAddress','DhcpSubnetMask','DhcpDefaultGateway','Domain','DhcpDomain','SearchList')){if($n -eq 'EnableDHCP'){[pscustomobject]@{Name=$n;Present=$true;Kind='DWord';Value=1}}else{[pscustomobject]@{Name=$n;Present=$false;Kind='ABSENT';Value=$null}}})
 [pscustomobject][ordered]@{Schema='network-configuration-evidence/1';StartedUTC='2026-01-01T09:59:59Z';FinishedUTC='2026-01-01T10:00:23Z';BootUTC='2026-01-01T08:00:00Z';MachineBinding=('a'*64);TargetGuid=$g;RegistryCaptured=$true;PersistentRoutesCaptured=$true;WmiCaptured=$true;DnsPolicyObserved=$false;RegistryFields=$fields;PersistentRoutes=@();WmiConfigurations=@([pscustomobject]@{Index=123;InterfaceIndex=14;SettingID=$g;IPEnabled=$true;DHCPEnabled=$true;IPAddress=@('169.254.5.6','fe80::1234');DefaultIPGateway=@()});Inventory=$r;Restorable=$false;RepairAuthorized=$false;MutationCommands=0}
}
$x=Profile;$r=Get-LocalDhcpProfileAssessment $x $now
Check candidate $r.Status CANDIDATE_REVIEW;Check interface $r.InterfaceIndex 14;Check wmi_index $r.WmiIndex 123;Check noauth $r.RepairAuthorized $false;Check no_restore $r.Restorable $false;Check no_native $r.NativeCertified $false;Check no_commands $r.MutationCommands 0
$cases=@(
 @{n='schema';c={$args[0].Schema='bad'}},@{n='restore';c={$args[0].Restorable=$true}},@{n='authorized';c={$args[0].RepairAuthorized=$true}},@{n='commands';c={$args[0].MutationCommands=1}},@{n='commands_string';c={$args[0].MutationCommands='0'}},@{n='machine';c={$args[0].MachineBinding='bad'}},
 @{n='stale';c={$args[0].FinishedUTC='2026-01-01T09:57:00Z'}},@{n='future';c={$args[0].FinishedUTC='2026-01-01T10:01:00Z'}},@{n='boot';c={$args[0].BootUTC='2026-01-01T10:00:00Z'}},@{n='inventory_outside';c={$args[0].StartedUTC='2026-01-01T10:00:05Z'}},
 @{n='healthy';c={((Sec $args[0].Inventory IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).IPAddress='192.0.2.3'}},@{n='target';c={$args[0].TargetGuid=[guid]::NewGuid().ToString()}},@{n='registry';c={$args[0].RegistryCaptured=$false}},@{n='wmi';c={$args[0].WmiCaptured=$false}},@{n='routes';c={$args[0].PersistentRoutesCaptured=$false}},@{n='policy';c={$args[0].DnsPolicyObserved=$true}},@{n='policy_string';c={$args[0].DnsPolicyObserved='false'}},
 @{n='duplicate_wmi';c={$args[0].WmiConfigurations+=@($args[0].WmiConfigurations[0])}},@{n='wmi_guid';c={$args[0].WmiConfigurations[0].SettingID=[guid]::NewGuid().ToString()}},@{n='wmi_interface';c={$args[0].WmiConfigurations[0].InterfaceIndex=99}},@{n='wmi_index';c={$args[0].WmiConfigurations[0].Index=-1}},@{n='wmi_index_string';c={$args[0].WmiConfigurations[0].Index='123'}},@{n='wmi_ip_disabled';c={$args[0].WmiConfigurations[0].IPEnabled=$false}},@{n='wmi_dhcp_disabled';c={$args[0].WmiConfigurations[0].DHCPEnabled=$false}},@{n='wmi_dhcp_string';c={$args[0].WmiConfigurations[0].DHCPEnabled='true'}},@{n='wmi_ip_mismatch';c={$args[0].WmiConfigurations[0].IPAddress=@('169.254.5.7')}},@{n='wmi_ip_multiple';c={$args[0].WmiConfigurations[0].IPAddress+=@('192.0.2.3')}},@{n='wmi_ip_bad';c={$args[0].WmiConfigurations[0].IPAddress+=@('invalid')}},@{n='wmi_gateway';c={$args[0].WmiConfigurations[0].DefaultIPGateway=@('192.0.2.1')}},@{n='persistent_route';c={$args[0].PersistentRoutes=@([pscustomobject]@{DestinationPrefix='10.0.0.0/8'})}},
 @{n='dhcp_off';c={($args[0].RegistryFields|Where-Object Name -eq EnableDHCP).Value=0}},@{n='dhcp_string';c={($args[0].RegistryFields|Where-Object Name -eq EnableDHCP).Value='1'}},@{n='dhcp_kind';c={($args[0].RegistryFields|Where-Object Name -eq EnableDHCP).Kind='String'}},@{n='missing_field';c={$args[0].RegistryFields=@($args[0].RegistryFields|Where-Object Name -ne 'NameServer')}},@{n='duplicate_field';c={($args[0].RegistryFields|Where-Object Name -eq 'Domain').Name='NameServer'}},@{n='inconsistent_absence';c={($args[0].RegistryFields|Where-Object Name -eq 'Domain').Value='x'}},@{n='static_dns';c={$r=$args[0].RegistryFields|Where-Object Name -eq NameServer;$r.Present=$true;$r.Kind='String';$r.Value='1.1.1.1'}},@{n='static_ip';c={$r=$args[0].RegistryFields|Where-Object Name -eq IPAddress;$r.Present=$true;$r.Kind='MultiString';$r.Value=@('192.0.2.3')}},@{n='static_gateway';c={$r=$args[0].RegistryFields|Where-Object Name -eq DefaultGateway;$r.Present=$true;$r.Kind='MultiString';$r.Value=@('192.0.2.1')}}
)
foreach($case in $cases){$x=Profile;& $case.c $x;$a=Get-LocalDhcpProfileAssessment $x $now;Check $case.n $a.Status BLOCKED;Check ($case.n+'_noauth') $a.RepairAuthorized $false;Check ($case.n+'_nocmd') $a.MutationCommands 0}
$x=Profile;$r=$x.RegistryFields|Where-Object Name -eq NameServer;$r.Present=$true;$r.Kind='String';$r.Value='';Check empty_dns (Get-LocalDhcpProfileAssessment $x $now).Status CANDIDATE_REVIEW
$x=Profile;$r=$x.RegistryFields|Where-Object Name -eq IPAddress;$r.Present=$true;$r.Kind='MultiString';$r.Value=@('0.0.0.0');Check placeholder (Get-LocalDhcpProfileAssessment $x $now).Status CANDIDATE_REVIEW
Check stale_clock (Get-LocalDhcpProfileAssessment (Profile) ($now.AddMinutes(2))).Status BLOCKED
$d=Join-Path ([IO.Path]::GetTempPath()) ('wura-profile-'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($d)
try{
 $path=Join-Path $d 'profile.json';$x=Profile;$a=Export-NetworkConfigurationEvidence $x $path;Check export_restorable $a.Restorable $false;Check export_auth $a.RepairAuthorized $false;Check digest (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() $a.Sha256
 $b=Import-NetworkConfigurationEvidence $path $a.Sha256;Check roundtrip (Get-LocalDhcpProfileAssessment $b $now).Status CANDIDATE_REVIEW
 $bytes=[IO.File]::ReadAllBytes($path);Check bom ([BitConverter]::ToString($bytes,0,3)) 'EF-BB-BF'
 Throws overwrite {Export-NetworkConfigurationEvidence $x $path};Check unchanged (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() $a.Sha256
 Throws bad_hash {Import-NetworkConfigurationEvidence $path ('b'*64)}
 [IO.File]::AppendAllText($path,'x');Throws tamper {Import-NetworkConfigurationEvidence $path $a.Sha256}
 $q=Join-Path $d 'nobom.json';[IO.File]::WriteAllBytes($q,[Text.UTF8Encoding]::new($false).GetBytes('{}'));$hash=(Get-FileHash -LiteralPath $q).Hash.ToLowerInvariant();Throws no_bom {Import-NetworkConfigurationEvidence $q $hash}
 $x.Restorable=$true;Throws misleading_export {Export-NetworkConfigurationEvidence $x (Join-Path $d 'false.json')}
}finally{[IO.Directory]::Delete($d,$true)}
function Later { $x=Profile;$x.StartedUTC='2026-01-01T10:01:00Z';$x.Inventory.StartedUTC='2026-01-01T10:01:01Z';$x.Inventory.FinishedUTC='2026-01-01T10:01:22Z';$x.FinishedUTC='2026-01-01T10:01:23Z';$x }
$c=Compare-NetworkConfigurationEvidence (Profile) (Later);Check compare_same $c.Status RECORDED_SETTINGS_UNCHANGED;Check compare_noauth $c.RepairAuthorized $false;Check compare_norestore $c.Restorable $false
$a=Later;$a.WmiConfigurations[0].IPAddress=@('192.0.2.3','fe80::1234');$c=Compare-NetworkConfigurationEvidence (Profile) $a;Check compare_lease $c.Status LEASE_DIFFERENCE_REVIEW;Check compare_lease_fields ($c.ObservedLeaseDifferences -join ',') 'WMI.IPAddress'
$a=Later;$v=$a.RegistryFields|Where-Object Name -eq NameServer;$v.Present=$true;$v.Kind='String';$v.Value='1.1.1.1';$c=Compare-NetworkConfigurationEvidence (Profile) $a;Check compare_dns $c.Status PERSISTENT_DIFFERENCE_REVIEW;Check compare_dns_fields ($c.PersistentDifferences -join ',') NameServer
$a=Later;$a.MachineBinding='b'*64;Check compare_machine (Compare-NetworkConfigurationEvidence (Profile) $a).Status BLOCKED
$a=Later;$a.TargetGuid=[guid]::NewGuid().ToString();Check compare_guid (Compare-NetworkConfigurationEvidence (Profile) $a).Status BLOCKED
$a=Later;$a.WmiConfigurations[0].Index=9;Check compare_index (Compare-NetworkConfigurationEvidence (Profile) $a).Status BLOCKED
$a=Later;$a.WmiConfigurations[0].DHCPEnabled=$false;Check compare_dhcp (Compare-NetworkConfigurationEvidence (Profile) $a).Status PERSISTENT_DIFFERENCE_REVIEW
$a=Later;$a.BootUTC='2026-01-01T10:00:40Z';$c=Compare-NetworkConfigurationEvidence (Profile) $a;Check compare_boot $c.RebootObserved $true;Check compare_boot_norestore $c.Restorable $false
Check compare_same_time (Compare-NetworkConfigurationEvidence (Profile) (Profile)).Status BLOCKED
$a=Later;$a.RegistryFields=@();Check compare_missing_fields (Compare-NetworkConfigurationEvidence (Profile) $a).Status BLOCKED
$a=Later;((Sec $a.Inventory IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 14).InterfaceMetric=9;Check compare_metric (Compare-NetworkConfigurationEvidence (Profile) $a).Status PERSISTENT_DIFFERENCE_REVIEW
$a=Later;$a.PersistentRoutes=@([pscustomobject]@{DestinationPrefix='10.1.0.0/16'});Check compare_route (Compare-NetworkConfigurationEvidence (Profile) $a).Status PERSISTENT_DIFFERENCE_REVIEW
foreach($case in @(@{v=0;s='COMMAND_REPORTED_REVIEW';c=$true},@{v=1;s='PENDING_REBOOT';c=$true},@{v=82;s='COMMAND_ERROR_REVIEW';c=$false},@{v=91;s='COMMAND_ERROR_REVIEW';c=$false},@{v=[uint32]::MaxValue;s='COMMAND_ERROR_REVIEW';c=$false},@{v='0';s='UNKNOWN_REVIEW';c=$false},@{v=$null;s='UNKNOWN_REVIEW';c=$false},@{v=-1;s='UNKNOWN_REVIEW';c=$false},@{v=$true;s='UNKNOWN_REVIEW';c=$false})){
 $r=Get-NetworkDhcpMethodResult $case.v;Check ('method_'+[string]$case.v) $r.Status $case.s;Check ('method_report_'+[string]$case.v) $r.CommandReported $case.c;Check ('method_unlock_'+[string]$case.v) $r.UnlockAuthorized $false;Check ('method_recovery_'+[string]$case.v) $r.RecoveryCertified $false;Check ('method_retry_'+[string]$case.v) $r.RetryAuthorized $false
}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
