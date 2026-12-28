$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkDecision.Core.psm1') -Force
$script:pass=0; $script:fail=0
function Check($Name,$Actual,$Expected) {
    if ($Actual -ceq $Expected) { $script:pass++; "PASS $Name" } else { $script:fail++; "FAIL $Name expected=$Expected actual=$Actual" }
}
$default=@{Inventory='OK';Adapters='SINGLE';Mode='DHCP';IPv4='VALID';Gateway='PRESENT';Dns='PASS';Tcp='PASS';BoundEvidence=$true;ComplexTopology=$false}
$cases=@(
    @{N='healthy'; D=@{}; I='HEALTHY'; A='NONE'},
    @{N='static_healthy'; D=@{Mode='STATIC'}; I='HEALTHY'; A='NONE'},
    @{N='apipa'; D=@{IPv4='APIPA';Gateway='ABSENT';Dns='FAIL';Tcp='FAIL'}; I='DHCP'; A='RENEW'},
    @{N='dhcp_missing'; D=@{IPv4='MISSING'}; I='DHCP'; A='RENEW'},
    @{N='dns'; D=@{Dns='FAIL'}; I='DNS'; A='FLUSH_DNS'},
    @{N='gateway'; D=@{Gateway='ABSENT'}; I='GATEWAY'; A='NONE'},
    @{N='internet'; D=@{Tcp='FAIL'}; I='INTERNET'; A='NONE'},
    @{N='no_adapter'; D=@{Adapters='NONE'}; I='NO_ADAPTER'; A='NONE'},
    @{N='static_incomplete'; D=@{Mode='STATIC';Gateway='ABSENT'}; I='STATIC_CONFIG'; A='NONE'},
    @{N='static_apipa'; D=@{Mode='STATIC';IPv4='APIPA'}; I='STATIC_CONFIG'; A='NONE'},
    @{N='unknown_mode'; D=@{Mode='UNKNOWN';IPv4='APIPA'}; I='UNKNOWN'; A='NONE'},
    @{N='inventory_failed'; D=@{Inventory='FAILED';Adapters='NONE'}; I='UNKNOWN'; A='NONE'},
    @{N='inventory_ambiguous'; D=@{Inventory='AMBIGUOUS'}; I='UNKNOWN'; A='NONE'},
    @{N='multi'; D=@{Adapters='MULTIPLE';Dns='FAIL'}; I='AMBIGUOUS'; A='NONE'},
    @{N='unbound'; D=@{BoundEvidence=$false}; I='AMBIGUOUS'; A='NONE'},
    @{N='vpn'; D=@{ComplexTopology=$true;IPv4='APIPA'}; I='AMBIGUOUS'; A='NONE'},
    @{N='duplicate'; D=@{IPv4='DUPLICATE'}; I='DUPLICATE_IP'; A='NONE'},
    @{N='gateway_unknown'; D=@{Gateway='UNKNOWN'}; I='UNKNOWN'; A='NONE'},
    @{N='dns_unknown'; D=@{Dns='UNKNOWN'}; I='UNKNOWN'; A='NONE'},
    @{N='tcp_unknown'; D=@{Tcp='UNKNOWN';Dns='FAIL'}; I='UNKNOWN'; A='NONE'},
    @{N='ipv4_unknown'; D=@{IPv4='UNKNOWN'}; I='UNKNOWN'; A='NONE'},
    @{N='both_fail'; D=@{Dns='FAIL';Tcp='FAIL'}; I='INTERNET'; A='NONE'}
)
foreach($c in $cases){ $p=$default.Clone(); foreach($k in $c.D.Keys){$p[$k]=$c.D[$k]}; $r=Get-NetworkDecision @p; Check "$($c.N)_issue" $r.Issue $c.I; Check "$($c.N)_action" $r.ProposedAction $c.A; Check "$($c.N)_consent" $r.RequiresConsent ($c.A -ne 'NONE') }
$gate=@{Action='RENEW';CurrentProposal='RENEW';Consent=$true;ProtectedSession=$true;RestorePointVerified=$true;InventoryFresh=$true;IdentityUnchanged=$true;DhcpConfirmed=$true;JournalReady=$true;DryRun=$false}
Check 'renew_gate' (Test-NetworkActionGate @gate).Allowed $true
foreach($k in @('Consent','ProtectedSession','RestorePointVerified','InventoryFresh','IdentityUnchanged','DhcpConfirmed','JournalReady')){$p=$gate.Clone();$p[$k]=$false;Check "gate_$k" (Test-NetworkActionGate @p).Allowed $false}
$p=$gate.Clone();$p.DryRun=$true;Check 'dry_run' (Test-NetworkActionGate @p).Allowed $false
$p=$gate.Clone();$p.CurrentProposal='NONE';Check 'proposal_changed' (Test-NetworkActionGate @p).Allowed $false
foreach($a in @('NONE','RELEASE','WINSOCK','TCPIP')){$p=$gate.Clone();$p.Action=$a;$p.CurrentProposal=$a;Check "blocked_$a" (Test-NetworkActionGate @p).Allowed $false}
$p=$gate.Clone();$p.Action='FLUSH_DNS';$p.CurrentProposal='FLUSH_DNS';$p.DhcpConfirmed=$false;Check 'dns_static_gate' (Test-NetworkActionGate @p).Allowed $true
"TOTAL=$($script:pass+$script:fail) PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1};exit 0
