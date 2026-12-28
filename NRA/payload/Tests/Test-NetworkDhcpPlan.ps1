$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkDhcpPlan.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
function Get-Sec($r,$n){$r.Sections | Where-Object Name -ceq $n}
function New-After {Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixture.json') -Raw | ConvertFrom-Json}
function New-Before {
 $r=New-After;$r.StartedUTC='2026-01-01T09:59:00Z';$r.FinishedUTC='2026-01-01T09:59:21Z'
 $s=Get-Sec $r IPv4Addresses;$a=$s.Rows | Where-Object InterfaceIndex -eq 14
 $a.IPAddress='169.254.5.6';$a.PrefixLength=16;$a.PrefixOrigin=2;$a.SuffixOrigin=4
 $s=Get-Sec $r IPv4Routes
 $s.Rows=@($s.Rows | Where-Object { $_.InterfaceIndex -ne 14 -or $_.DestinationPrefix -in @('224.0.0.0/4','255.255.255.255/32') });$s.Count=$s.Rows.Count
 $r
}
function New-Evidence {
 [pscustomobject]@{Route=[pscustomobject]@{InterfaceIndex=14;InterfaceAlias='Wi-Fi';NextHop='192.0.2.1'};Tcp=@([pscustomobject]@{RemoteAddress='1.1.1.1';Port=443;InterfaceAlias='Wi-Fi';SourceAddress='192.0.2.3';TcpTestSucceeded=$true},[pscustomobject]@{RemoteAddress='8.8.8.8';Port=443;InterfaceAlias='Wi-Fi';SourceAddress='192.0.2.3';TcpTestSucceeded=$true});Dns=[pscustomobject]@{Query='www.microsoft.com';Type='A';DnsOnly=$true;NoHostsFile=$true;Answers=@('23.60.190.99')}}
}
$plan=Get-NetworkDhcpPlan (New-Before)
Check candidate $plan.Status CANDIDATE_ONLY;Check action $plan.Action RENEW;Check index $plan.InterfaceIndex 14;Check alias $plan.InterfaceAlias 'Wi-Fi';Check noauth $plan.RepairAuthorized $false;Check nocmd $plan.MutationCommands 0;Check nocert $plan.NativeCertified $false
$cases=@(
 @{Name='healthy';Change={param($r) $s=Get-Sec $r IPv4Addresses;($s.Rows|Where-Object InterfaceIndex -eq 14).IPAddress='192.0.2.3'}},
 @{Name='static';Change={param($r) ((Get-Sec $r IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 14).Dhcp=0}},
 @{Name='duplicate';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).AddressState=2}},
 @{Name='tentative';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).AddressState=1}},
 @{Name='manual_origin';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).SuffixOrigin=2}},
 @{Name='wrong_prefix';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).PrefixLength=24}},
 @{Name='reserved_apipa';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).IPAddress='169.254.0.5'}},
 @{Name='skip_source';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).SkipAsSource=$true}},
 @{Name='other_active';Change={param($r) ((Get-Sec $r IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 10).ConnectionState=1}},
 @{Name='custom_route';Change={param($r) ((Get-Sec $r IPv4Routes).Rows|Where-Object InterfaceIndex -eq 14|Select-Object -First 1).DestinationPrefix='10.1.0.0/16'}},
 @{Name='dns_mismatch';Change={param($r) ((Get-Sec $r IPv4DNS).Rows|Where-Object InterfaceIndex -eq 14).InterfaceAlias='OTHER'}},
 @{Name='incomplete';Change={param($r) $r.InventoryStatus='INCOMPLETE'}},
 @{Name='ipv6_default';Change={param($r) $s=Get-Sec $r IPv6DefaultRoutes;$s.Rows=@([pscustomobject]@{InterfaceIndex=14});$s.Count=1}},
 @{Name='virtual';Change={param($r) ((Get-Sec $r Adapters).Rows|Where-Object InterfaceIndex -eq 14).Virtual=$true}},
 @{Name='origin_string';Change={param($r) ((Get-Sec $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).PrefixOrigin='2'}}
)
foreach($c in $cases){$b=New-Before;& $c.Change $b;$r=Get-NetworkDhcpPlan $b;Check $c.Name $r.Status BLOCKED;Check ($c.Name+'_action') $r.Action NONE;Check ($c.Name+'_noauth') $r.RepairAuthorized $false;Check ($c.Name+'_nocmd') $r.MutationCommands 0}
$r=Get-NetworkDhcpPlan (New-After);Check already_healthy $r.Status BLOCKED
$r=Compare-NetworkDhcpObservation (New-Before) (New-After) (New-Evidence)
Check recovered $r.Status RECOVERY_OBSERVED;Check unchanged $r.OtherRecordedRowsUnchanged $true;Check noauth_post $r.RepairAuthorized $false;Check nocert_post $r.NativeCertified $false;Check nocmd_post $r.MutationCommands 0
$cases=@(
 @{Name='old_stamp';Change={param($b,$a,$e) $a.StartedUTC='2026-01-01T09:58:00Z'}},
 @{Name='far_stamp';Change={param($b,$a,$e) $a.StartedUTC='2026-01-01T10:20:00Z';$a.FinishedUTC='2026-01-01T10:20:21Z'}},
 @{Name='guid_changed';Change={param($b,$a,$e) ((Get-Sec $a Adapters).Rows|Where-Object InterfaceIndex -eq 14).InterfaceGuid=[guid]::NewGuid().ToString()}},
 @{Name='static_after';Change={param($b,$a,$e) ((Get-Sec $a IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 14).Dhcp=0}},
 @{Name='static_origin';Change={param($b,$a,$e) ((Get-Sec $a IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).PrefixOrigin=1}},
 @{Name='metric_changed';Change={param($b,$a,$e) ((Get-Sec $a IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 14).InterfaceMetric=9}},
 @{Name='other_dns';Change={param($b,$a,$e) ((Get-Sec $a IPv4DNS).Rows|Where-Object InterfaceIndex -eq 10).ServerAddresses=@('192.0.2.2')}},
 @{Name='other_ip';Change={param($b,$a,$e) ((Get-Sec $a IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 10).IPAddress='169.254.3.8'}},
 @{Name='other_os';Change={param($b,$a,$e) (Get-Sec $a OS).Rows[0].BuildNumber='19045'}},
 @{Name='wrong_tcp_source';Change={param($b,$a,$e) $e.Tcp[0].SourceAddress='192.0.2.77'}},
 @{Name='tcp_failed';Change={param($b,$a,$e) $e.Tcp[0].TcpTestSucceeded=$false}},
 @{Name='dns_failed';Change={param($b,$a,$e) $e.Dns.Answers=@()}},
 @{Name='before_not_apipa';Change={param($b,$a,$e) ((Get-Sec $b IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).IPAddress='192.0.2.3'}},
 @{Name='post_origin_string';Change={param($b,$a,$e) ((Get-Sec $a IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).SuffixOrigin='3'}}
)
foreach($c in $cases){$b=New-Before;$a=New-After;$e=New-Evidence;& $c.Change $b $a $e;$r=Compare-NetworkDhcpObservation $b $a $e;Check $c.Name $r.Status UNCONFIRMED;Check ($c.Name+'_noauth') $r.RepairAuthorized $false;Check ($c.Name+'_nocert') $r.NativeCertified $false;Check ($c.Name+'_nocmd') $r.MutationCommands 0}
$a=New-After;foreach($s in $a.Sections){[array]::Reverse($s.Rows)};$r=Compare-NetworkDhcpObservation (New-Before) $a (New-Evidence);Check reorder $r.Status RECOVERY_OBSERVED
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
