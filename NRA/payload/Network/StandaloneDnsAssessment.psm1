# Read-only decision. Never authorizes a native command.
Set-StrictMode -Version Latest
function Get-StandaloneDnsAssessment {
 [CmdletBinding()]param([Parameter(Mandatory)]$Topology,[Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Tcp,[Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Dns)
 $r=[ordered]@{Status='BLOCKED';Reason='Evidence incomplete or ambiguous';RepairAuthorized=$false;MutationCommands=0}
 try {
  if($Topology.Status -cne 'CANDIDATE' -or $Topology.Mode -cne 'DHCP' -or $Topology.IPv4 -cne 'VALID' -or @($Topology.Dns).Count -ne 1){throw 'Unique DHCP IPv4 path and one DNS server required'}
  $server=[Net.IPAddress]::Parse([string]$Topology.Dns[0]);if($server.AddressFamily -ne 'InterNetwork' -or [Net.IPAddress]::IsLoopback($server) -or $server.Equals([Net.IPAddress]::Any)){throw 'Invalid DNS server'}
  if($Tcp.Count -ne 2){throw 'Two TCP observations required'}
  foreach($ip in @('1.1.1.1','8.8.8.8')){
   $t=@($Tcp|Where-Object RemoteAddress -ceq $ip)
   if($t.Count -ne 1 -or $t[0].Port -ne 443 -or $t[0].TcpTestSucceeded -isnot [bool] -or -not $t[0].TcpTestSucceeded -or $t[0].InterfaceAlias -cne $Topology.InterfaceAlias -or $t[0].SourceAddress -cne $Topology.SourceIPv4){throw 'TCP path unconfirmed'}
  }
  if($Dns.Count -ne 4){throw 'Four DNS observations required'}
  foreach($d in $Dns){
   if($d.Answers -isnot [array] -or $d.ErrorId -isnot [string]){throw 'Invalid DNS evidence shape'}
   if($d.Status -ceq 'ANSWER'){
    if($d.Answers.Count -eq 0 -or $d.ErrorId -cne ''){throw 'Inconsistent positive DNS evidence'}
    foreach($answer in $d.Answers){
     $parsed=$null
     if($answer -isnot [string] -or -not [Net.IPAddress]::TryParse($answer,[ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork' -or $parsed.ToString() -cne $answer -or [Net.IPAddress]::IsLoopback($parsed) -or $parsed.Equals([Net.IPAddress]::Any)){throw 'Invalid DNS answer'}
    }
   }elseif($d.Status -ceq 'NEGATIVE'){
    if($d.Answers.Count -ne 0 -or $d.ErrorId -cnotmatch '^(DNS_ERROR_RCODE_NAME_ERROR|DNS_INFO_NO_RECORDS)(,|$)'){throw 'Inconsistent negative DNS evidence'}
   }else{throw 'Unknown DNS evidence'}
  }
  $negative=0
  foreach($name in @('www.microsoft.com.','www.cloudflare.com.')){
   $normal=@($Dns|Where-Object {$_.Name -ceq $name -and $_.Mode -ceq 'SYSTEM'})
   $direct=@($Dns|Where-Object {$_.Name -ceq $name -and $_.Mode -ceq 'EXPLICIT'})
   if($normal.Count -ne 1 -or $direct.Count -ne 1 -or $normal[0].Server -cne '' -or $direct[0].Server -cne $server.ToString() -or $direct[0].Status -cne 'ANSWER'){throw 'Explicit server answer unconfirmed'}
   if($normal[0].Status -ceq 'NEGATIVE'){$negative++}elseif($normal[0].Status -cne 'ANSWER'){throw 'System DNS outcome unknown'}
  }
  if($negative -eq 2){$r.Status='CANDIDATE_REVIEW';$r.Reason='System negative results and explicit server answers observed; cache cause not established'}
  elseif($negative -eq 0){$r.Status='HEALTHY_OBSERVED';$r.Reason='Both system and explicit DNS queries answered'}
  else{$r.Reason='Mixed system DNS outcomes'}
 }catch{$r.Reason=$_.Exception.Message}
 [pscustomobject]$r
}
Export-ModuleMember -Function Get-StandaloneDnsAssessment
