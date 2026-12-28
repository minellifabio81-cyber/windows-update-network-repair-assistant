param([Parameter(Mandatory)][string]$TopologyModule,[Parameter(Mandatory)][string]$InventoryPath)
$ErrorActionPreference='Stop'
Import-Module $TopologyModule -Force
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkEvidence.ReadOnly.psm1') -Force
$t=Get-NetworkTopology (Get-Content -LiteralPath $InventoryPath -Raw | ConvertFrom-Json)
function New-Evidence {
 # Transcription of user-provided native command results, NOT live measurement.
 [pscustomobject]@{Route=[pscustomobject]@{InterfaceIndex=14;InterfaceAlias='Wi-Fi';NextHop='192.0.2.1'};Tcp=@([pscustomobject]@{RemoteAddress='1.1.1.1';Port=443;InterfaceAlias='Wi-Fi';SourceAddress='192.0.2.3';TcpTestSucceeded=$true},[pscustomobject]@{RemoteAddress='8.8.8.8';Port=443;InterfaceAlias='Wi-Fi';SourceAddress='192.0.2.3';TcpTestSucceeded=$true});Dns=[pscustomobject]@{Query='www.microsoft.com';Type='A';DnsOnly=$true;NoHostsFile=$true;Answers=@('23.60.190.99')}}
}
$script:p=0;$script:f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
$r=Get-NetworkEvidence $t (New-Evidence)
Check native_status $r.Status OBSERVED_OK
Check native_tcp $r.Tcp PASS
Check native_dns $r.Dns PASS
Check native_path $r.PathMatched $true
$cases=@(
 @{Name='other_route';Expected='UNKNOWN';Change={param($e)$e.Route.InterfaceIndex=10}},
 @{Name='other_gateway';Expected='UNKNOWN';Change={param($e)$e.Route.NextHop='192.0.2.2'}},
 @{Name='other_alias';Expected='UNKNOWN';Change={param($e)$e.Tcp[0].InterfaceAlias='VPN'}},
 @{Name='other_source';Expected='UNKNOWN';Change={param($e)$e.Tcp[1].SourceAddress='10.1.0.2'}},
 @{Name='missing_probe';Expected='UNKNOWN';Change={param($e)$e.Tcp=@($e.Tcp[0])}},
 @{Name='duplicate_target';Expected='UNKNOWN';Change={param($e)$e.Tcp[1].RemoteAddress='1.1.1.1'}},
 @{Name='wrong_port';Expected='UNKNOWN';Change={param($e)$e.Tcp[0].Port=80}},
 @{Name='string_boolean';Expected='UNKNOWN';Change={param($e)$e.Tcp[0].TcpTestSucceeded='False'}},
 @{Name='mixed_tcp';Expected='INCONCLUSIVE';Change={param($e)$e.Tcp[0].TcpTestSucceeded=$false}},
 @{Name='failed_tcp';Expected='INCONCLUSIVE';Change={param($e)$e.Tcp[0].TcpTestSucceeded=$false;$e.Tcp[1].TcpTestSucceeded=$false}},
 @{Name='dns_no_answer';Expected='INCONCLUSIVE';Change={param($e)$e.Dns.Answers=@()}},
 @{Name='dns_ipv6_only';Expected='INCONCLUSIVE';Change={param($e)$e.Dns.Answers=@('::1')}},
 @{Name='dns_bad_answer';Expected='INCONCLUSIVE';Change={param($e)$e.Dns.Answers=@('not-ip')}},
 @{Name='dns_wrong_name';Expected='UNKNOWN';Change={param($e)$e.Dns.Query='example.com'}},
 @{Name='dns_hosts_allowed';Expected='UNKNOWN';Change={param($e)$e.Dns.NoHostsFile=$false}},
 @{Name='dns_not_dns_only';Expected='UNKNOWN';Change={param($e)$e.Dns.DnsOnly=$false}}
)
foreach($c in $cases){$e=New-Evidence;& $c.Change $e;$r=Get-NetworkEvidence $t $e;Check $c.Name $r.Status $c.Expected;Check ($c.Name+'_no_repair') $r.RepairAuthorized $false;Check ($c.Name+'_no_bound_dns') $r.BoundDns $false;Check ($c.Name+'_no_freshness') $r.FreshnessVerified $false}
$r=Get-NetworkEvidence $t (New-Evidence);Check native_no_repair $r.RepairAuthorized $false;Check native_no_bound_dns $r.BoundDns $false;Check native_no_freshness $r.FreshnessVerified $false
$t.Status='AMBIGUOUS';$r=Get-NetworkEvidence $t (New-Evidence);Check ambiguous_topology $r.Status UNKNOWN;Check ambiguous_no_repair $r.RepairAuthorized $false
"TOTAL=$($script:p+$script:f) PASS=$script:p FAIL=$script:f"
if($script:f){exit 1};exit 0
