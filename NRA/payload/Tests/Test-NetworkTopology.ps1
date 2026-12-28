param([Parameter(Mandatory)][string]$InventoryPath)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkTopology.ReadOnly.psm1') -Force
$raw=Get-Content -LiteralPath $InventoryPath -Raw
function New-Report {ConvertFrom-Json -InputObject $raw}
function Section($r,$n){$r.Sections | Where-Object Name -eq $n}
$script:pass=0;$script:fail=0
function Check($n,$a,$e){if($a -ceq $e){$script:pass++;"PASS $n"}else{$script:fail++;"FAIL $n expected=$e actual=$a"}}
$r=New-Report;$t=Get-NetworkTopology $r
Check 'native_fixture_candidate' $t.Status 'CANDIDATE'
Check 'native_fixture_wifi' $t.InterfaceIndex 14
Check 'native_fixture_mode' $t.Mode 'DHCP'
Check 'native_fixture_ipv4' $t.IPv4 'VALID'
Check 'native_fixture_source' $t.SourceIPv4 '192.0.2.3'
Check 'native_fixture_gateway' $t.Gateway '192.0.2.1'
Check 'native_fixture_dns' $t.Dns[0] '192.0.2.1'
Check 'native_fixture_never_authorizes' $t.RepairAuthorized $false
Check 'native_fixture_complex_not_excluded' $t.ComplexTopology $true
$cases=@(
 @{Name='failed_inventory';Expected='UNKNOWN';Change={param($r)$r.InventoryStatus='INCOMPLETE'}},
 @{Name='failed_section';Expected='UNKNOWN';Change={param($r)(Section $r IPv4Routes).Status='FAILED'}},
 @{Name='count_mismatch';Expected='UNKNOWN';Change={param($r)(Section $r Adapters).Count=18}},
 @{Name='missing_section';Expected='UNKNOWN';Change={param($r)$r.Sections=@($r.Sections | Where-Object Name -ne 'IPv4DNS')}},
 @{Name='duplicate_section';Expected='UNKNOWN';Change={param($r)$r.Sections+= (Section $r Adapters)}},
 @{Name='second_connected_interface';Expected='AMBIGUOUS';Change={param($r)((Section $r IPv4Interfaces).Rows | Where-Object InterfaceIndex -eq 10).ConnectionState=1}},
 @{Name='no_default_route';Expected='AMBIGUOUS';Change={param($r)$s=Section $r IPv4Routes;$s.Rows=@($s.Rows | Where-Object DestinationPrefix -ne '0.0.0.0/0');$s.Count=$s.Rows.Count}},
 @{Name='second_default_route';Expected='AMBIGUOUS';Change={param($r)$s=Section $r IPv4Routes;$s.Rows+=@($s.Rows | Where-Object DestinationPrefix -eq '0.0.0.0/0');$s.Count=$s.Rows.Count}},
 @{Name='ipv6_default';Expected='AMBIGUOUS';Change={param($r)$s=Section $r IPv6DefaultRoutes;$s.Rows=@([pscustomobject]@{DestinationPrefix='::/0'});$s.Count=1}},
 @{Name='route_wrong_index';Expected='AMBIGUOUS';Change={param($r)((Section $r IPv4Routes).Rows | Where-Object DestinationPrefix -eq '0.0.0.0/0').InterfaceIndex=10}},
 @{Name='virtual_primary';Expected='AMBIGUOUS';Change={param($r)((Section $r Adapters).Rows | Where-Object InterfaceIndex -eq 14).Virtual=$true}},
 @{Name='disconnected_primary';Expected='AMBIGUOUS';Change={param($r)((Section $r Adapters).Rows | Where-Object InterfaceIndex -eq 14).Status='Disconnected'}},
 @{Name='duplicate_ip';Expected='DUPLICATE_IP';Change={param($r)((Section $r IPv4Addresses).Rows | Where-Object InterfaceIndex -eq 14).AddressState=2}},
 @{Name='tentative_ip';Expected='AMBIGUOUS';Change={param($r)((Section $r IPv4Addresses).Rows | Where-Object InterfaceIndex -eq 14).AddressState=1}},
 @{Name='skip_source';Expected='AMBIGUOUS';Change={param($r)((Section $r IPv4Addresses).Rows | Where-Object InterfaceIndex -eq 14).SkipAsSource=$true}},
 @{Name='apipa_primary';Expected='UNKNOWN';Change={param($r)((Section $r IPv4Addresses).Rows | Where-Object InterfaceIndex -eq 14).IPAddress='169.254.1.1'}},
 @{Name='invalid_guid';Expected='UNKNOWN';Change={param($r)((Section $r Adapters).Rows | Where-Object InterfaceIndex -eq 14).InterfaceGuid='invalid'}},
 @{Name='invalid_dhcp_enum';Expected='UNKNOWN';Change={param($r)((Section $r IPv4Interfaces).Rows | Where-Object InterfaceIndex -eq 14).Dhcp=3}},
 @{Name='invalid_gateway';Expected='UNKNOWN';Change={param($r)((Section $r IPv4Routes).Rows | Where-Object DestinationPrefix -eq '0.0.0.0/0').NextHop='0.0.0.0'}},
 @{Name='static_candidate';Expected='CANDIDATE';Change={param($r)((Section $r IPv4Interfaces).Rows | Where-Object InterfaceIndex -eq 14).Dhcp=0}}
)
foreach($c in $cases){$r=New-Report;& $c.Change $r;$t=Get-NetworkTopology $r;Check $c.Name $t.Status $c.Expected;Check ($c.Name+'_never_authorizes') $t.RepairAuthorized $false}
"TOTAL=$($script:pass+$script:fail) PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1};exit 0
