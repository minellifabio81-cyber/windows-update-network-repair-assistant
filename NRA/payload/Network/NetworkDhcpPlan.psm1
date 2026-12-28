# Read-only DHCP planning and post-observation. No command execution or authority.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'NetworkTopology.ReadOnly.psm1') -Scope Local
Import-Module (Join-Path $PSScriptRoot 'NetworkEvidence.ReadOnly.psm1') -Scope Local
function Read-Section($Report,[string]$Name){
 $s=@($Report.Sections | Where-Object Name -ceq $Name)
 if($s.Count -ne 1 -or $s[0].Status -cne 'OK'){throw "Missing section $Name"}
 $s[0].Rows
}
function Test-Number($v){$v -is [int] -or $v -is [long] -or $v -is [uint32] -or $v -is [uint16] -or $v -is [byte]}
function Read-Stamp($Value){
 if($Value -is [datetime]){if($Value.Kind -ne [DateTimeKind]::Utc){throw 'UTC required'};return [DateTimeOffset]$Value}
 if($Value -isnot [string] -or $Value -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$'){throw 'UTC required'}
 [DateTimeOffset]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)
}
function Get-NetworkDhcpPlan {
 [CmdletBinding()]param([Parameter(Mandatory)]$Report)
 $r=[ordered]@{Status='BLOCKED';Reason='Inventario non idoneo';Action='NONE';InterfaceGuid=$null;InterfaceIndex=$null;InterfaceAlias=$null;RepairAuthorized=$false;MutationCommands=0;NativeCertified=$false}
 try {
  $t=Get-NetworkTopology -Report $Report
  if($t.Status -cne 'AMBIGUOUS' -or $t.IPv4 -cne 'APIPA' -or $t.Mode -cne 'DHCP'){return [pscustomobject]$r}
  $idx=$t.InterfaceIndex
  $a=@(Read-Section $Report IPv4Addresses | Where-Object InterfaceIndex -eq $idx)
  if($a.Count -ne 1 -or $a[0].AddressState -ne 4 -or $a[0].PrefixLength -ne 16 -or -not (Test-Number $a[0].PrefixOrigin) -or -not (Test-Number $a[0].SuffixOrigin) -or $a[0].PrefixOrigin -ne 2 -or $a[0].SuffixOrigin -ne 4 -or $a[0].SkipAsSource -ne $false){throw 'APIPA non preferito o origine non verificata'}
  $ip=[Net.IPAddress]::Parse($a[0].IPAddress).GetAddressBytes()
  if($ip[2] -eq 0 -or $ip[2] -eq 255){throw 'APIPA riservato'}
  $d=@(Read-Section $Report IPv4DNS | Where-Object InterfaceIndex -eq $idx)
  if($d.Count -ne 1 -or $d[0].InterfaceAlias -cne $t.InterfaceAlias){throw 'Inventario DNS incoerente'}
  foreach($server in $d[0].ServerAddresses){
   $parsed=$null
   if($server -isnot [string] -or -not [Net.IPAddress]::TryParse($server,[ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork' -or $parsed.ToString() -cne $server){throw 'DNS address invalid'}
  }
  # The restricted plan accepts only the expected local, multicast and broadcast routes.
  $allowed=@('169.254.0.0/16',($a[0].IPAddress+'/32'),'169.254.255.255/32','224.0.0.0/4','255.255.255.255/32')
  foreach($route in @(Read-Section $Report IPv4Routes | Where-Object InterfaceIndex -eq $idx)){
   if($route.InterfaceAlias -cne $t.InterfaceAlias -or $route.NextHop -cne '0.0.0.0' -or $route.State -ne 0 -or -not (Test-Number $route.Protocol) -or $route.Protocol -ne 2 -or $route.DestinationPrefix -cnotin $allowed){throw 'Route non standard: revisione manuale'}
  }
  $r.Status='CANDIDATE_ONLY';$r.Action='RENEW';$r.Reason='APIPA DHCP osservato; serve verifica nativa fresca e consenso. Nessun release o reset globale.'
  $r.InterfaceGuid=$t.InterfaceGuid;$r.InterfaceIndex=$idx;$r.InterfaceAlias=$t.InterfaceAlias
 }catch{$r.Reason=$_.Exception.Message}
 [pscustomobject]$r
}
function Get-OtherRowsSignature($Report,$Index){
 # Compare only the recorded fields, ignoring ordering; a difference is not proof of damage.
 $parts=@()
 foreach($name in @('Adapters','IPv4Interfaces','IPv4Addresses','IPv4Routes','IPv4DNS','IPv6Interfaces','IPv6DefaultRoutes')){
  $rows=@(Read-Section $Report $name | Where-Object InterfaceIndex -ne $Index | ForEach-Object {ConvertTo-Json -InputObject $_ -Depth 12 -Compress} | Sort-Object -CaseSensitive)
  $parts+=@([pscustomobject]@{Name=$name;Rows=$rows})
 }
 ConvertTo-Json -InputObject $parts -Depth 16 -Compress
}
function Compare-NetworkDhcpObservation {
 [CmdletBinding()]param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)]$After,[Parameter(Mandatory)]$Evidence)
 $r=[ordered]@{Status='UNCONFIRMED';Reason='Esito non verificabile';OtherRecordedRowsUnchanged=$false;RepairAuthorized=$false;NativeCertified=$false;MutationCommands=0}
 try{
  $p=Get-NetworkDhcpPlan -Report $Before
  if($p.Status -cne 'CANDIDATE_ONLY'){throw 'Inventario precedente non idoneo'}
  $b=Read-Stamp $Before.FinishedUTC;$a=Read-Stamp $After.StartedUTC
  if($a -le $b -or ($a-$b).TotalMinutes -gt 10){throw 'Sequenza temporale non valida'}
  $t=Get-NetworkTopology -Report $After
  if($t.Status -cne 'CANDIDATE' -or $t.Mode -cne 'DHCP' -or $t.InterfaceGuid -cne $p.InterfaceGuid -or $t.InterfaceIndex -ne $p.InterfaceIndex -or $t.InterfaceAlias -cne $p.InterfaceAlias){throw 'Identita o DHCP non confermati'}
  $idx=$p.InterfaceIndex
  $oldOS=ConvertTo-Json -InputObject @(Read-Section $Before OS) -Compress
  $newOS=ConvertTo-Json -InputObject @(Read-Section $After OS) -Compress
  if($oldOS -cne $newOS){throw 'Inventario OS differente'}
  $ips=@(Read-Section $After IPv4Addresses | Where-Object InterfaceIndex -eq $idx)
  if($ips.Count -ne 1 -or -not (Test-Number $ips[0].PrefixOrigin) -or -not (Test-Number $ips[0].SuffixOrigin) -or $ips[0].PrefixOrigin -ne 3 -or $ips[0].SuffixOrigin -ne 3){throw 'Origine DHCP non confermata'}
  $old=ConvertTo-Json -InputObject @(Read-Section $Before IPv4Interfaces | Where-Object InterfaceIndex -eq $idx) -Compress
  $new=ConvertTo-Json -InputObject @(Read-Section $After IPv4Interfaces | Where-Object InterfaceIndex -eq $idx) -Compress
  if($old -cne $new){throw 'Impostazioni interfaccia cambiate'}
  # Compare recorded target adapter and IPv6 settings as well, not only IPv4 interface metrics.
  foreach($section in @('Adapters','IPv6Interfaces')){
   $oldTarget=ConvertTo-Json -InputObject @(Read-Section $Before $section | Where-Object InterfaceIndex -eq $idx) -Compress
   $newTarget=ConvertTo-Json -InputObject @(Read-Section $After $section | Where-Object InterfaceIndex -eq $idx) -Compress
   if($oldTarget -cne $newTarget){throw 'Target adapter or IPv6 settings changed'}
  }
  if((Get-OtherRowsSignature $Before $idx) -cne (Get-OtherRowsSignature $After $idx)){throw 'Inventario di altre interfacce cambiato'}
  $r.OtherRecordedRowsUnchanged=$true
  $e=Get-NetworkEvidence -Topology $t -Evidence $Evidence
  if($e.Status -cne 'OBSERVED_OK'){throw 'Connettivita non confermata'}
  $r.Status='RECOVERY_OBSERVED';$r.Reason='IPv4 DHCP e connettivita osservati; non prova che un comando abbia causato il recupero, ne certifica un rollback.'
 }catch{$r.Reason=$_.Exception.Message}
 [pscustomobject]$r
}
Export-ModuleMember -Function Get-NetworkDhcpPlan,Compare-NetworkDhcpObservation
