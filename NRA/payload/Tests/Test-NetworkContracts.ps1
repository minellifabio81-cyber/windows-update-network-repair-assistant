$ErrorActionPreference='Stop'
foreach($m in @('NetworkDecision.Core','NetworkTopology.ReadOnly','NetworkEvidence.ReadOnly','NetworkAssessment')){Import-Module (Join-Path $PSScriptRoot ('../Network/'+$m+'.psm1')) -Force}
$raw=Get-Content (Join-Path $PSScriptRoot 'fixture.json') -Raw
function New-Report{ConvertFrom-Json $raw}
function Section($r,$n){$r.Sections|Where-Object Name -eq $n}
function T{Get-NetworkTopology (New-Report)}
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
$before=T;$after=T
$e=[pscustomobject]@{Status='OBSERVED_OK';Tcp='PASS';Dns='PASS';PathMatched=$true}
$r=Get-NetworkAssessment $before $after $e
Check healthy_observation $r.Status OBSERVED_OK;Check no_authorization $r.RepairAuthorized $false;Check no_mutation $r.MutationCommands 0
foreach($field in @('InterfaceIndex','InterfaceGuid','InterfaceAlias','SourceIPv4','Gateway','Mode','Dns')){
 $after=T;$after.$field='changed';$r=Get-NetworkAssessment $before $after $e;Check ('changed_'+$field) $r.Status UNKNOWN;Check ('blocked_'+$field) $r.RepairAuthorized $false
}
$after=T;$e.Status='INCONCLUSIVE';$e.Tcp='MIXED';$r=Get-NetworkAssessment $before $after $e;Check partial_observation $r.Status INCONCLUSIVE;Check partial_no_action $r.ProposedAction NONE
$e.PathMatched='true';$r=Get-NetworkAssessment $before $after $e;Check string_path_rejected $r.Status UNKNOWN
$gate=@{Action='RENEW';CurrentProposal='RENEW';Consent=$true;ProtectedSession=$true;RestorePointVerified=$true;InventoryFresh=$true;IdentityUnchanged=$true;DhcpConfirmed=$true;JournalReady=$true;DryRun=$false}
foreach($k in @('Consent','ProtectedSession','RestorePointVerified','InventoryFresh','IdentityUnchanged','DhcpConfirmed','JournalReady','DryRun')){foreach($bad in @('true','false',1,0)){$g=$gate.Clone();$g[$k]=$bad;Check ('gate_type_'+$k+'_'+$bad) (Test-NetworkActionGate @g).Allowed $false}}
$d=@{Inventory='OK';Adapters='SINGLE';Mode='DHCP';IPv4='VALID';Gateway='PRESENT';Dns='FAIL';Tcp='MIXED';BoundEvidence=$true;ComplexTopology=$false}
foreach($tcp in @('MIXED','NOT_CONFIRMED')){$d.Tcp=$tcp;$x=Get-NetworkDecision @d;Check ('contract_'+$tcp) $x.Issue UNKNOWN;Check ('no_action_'+$tcp) $x.ProposedAction NONE}
$d.BoundEvidence='true';$bad=$false;try{[void](Get-NetworkDecision @d)}catch{$bad=$true};Check strict_decision_boolean $bad $true
$r=New-Report;$r.FinishedUTC='2025-01-01T10:00:00Z';Check reversed_time (Get-NetworkTopology $r).Status UNKNOWN
$r=New-Report;$r.RepairAuthorized=$true;Check reject_mutation_claim (Get-NetworkTopology $r).Status UNKNOWN
$r=New-Report;$r.MutationCommands='0';Check reject_string_mutation_count (Get-NetworkTopology $r).Status UNKNOWN
$r=New-Report;((Section $r IPv4Addresses).Rows|Where-Object InterfaceIndex -eq 14).IPAddress='0xC0000203';Check reject_noncanonical_ip (Get-NetworkTopology $r).Status UNKNOWN
$r=New-Report;((Section $r IPv4DNS).Rows|Where-Object InterfaceIndex -eq 14).InterfaceAlias='OTHER';Check reject_dns_alias (Get-NetworkTopology $r).Status UNKNOWN
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
