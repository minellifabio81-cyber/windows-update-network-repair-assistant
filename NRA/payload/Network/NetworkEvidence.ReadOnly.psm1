# Correlates diagnostic observations; never grants permission to mutate.
Set-StrictMode -Version Latest
function Get-NetworkEvidence {
 [CmdletBinding()]param([Parameter(Mandatory)]$Topology,[Parameter(Mandatory)]$Evidence)
 $result=[ordered]@{Status='UNKNOWN';Reason='Incomplete evidence';Tcp='UNKNOWN';Dns='UNKNOWN';PathMatched=$false;BoundDns=$false;FreshnessVerified=$false;RepairAuthorized=$false}
 try {
  if($Topology.Status -ne 'CANDIDATE'){return [pscustomobject]$result}
  $r=$Evidence.Route
  if($r.InterfaceIndex -isnot [int] -and $r.InterfaceIndex -isnot [long]){throw 'Invalid interface index'}
  if($r.NextHop -isnot [string] -or $r.InterfaceAlias -isnot [string]){throw 'Invalid route field type'}
  if($r.InterfaceIndex -ne $Topology.InterfaceIndex -or $r.NextHop -ne $Topology.Gateway -or $r.InterfaceAlias -cne $Topology.InterfaceAlias -or [string]::IsNullOrWhiteSpace($r.InterfaceAlias)){throw 'Route does not match inventory'}
  $targets=@('1.1.1.1','8.8.8.8')
  $observations=@($Evidence.Tcp)
  if($observations.Count -ne $targets.Count){throw 'Missing or extra TCP observation'}
  foreach($ob in $observations){if($ob.RemoteAddress -isnot [string] -or $ob.InterfaceAlias -isnot [string] -or $ob.SourceAddress -isnot [string]){throw 'Invalid TCP field type'}}
  $passed=0
  foreach($target in $targets){
   $match=@($observations | Where-Object RemoteAddress -eq $target)
   if($match.Count -ne 1){throw 'Missing or duplicate target'}
   $t=$match[0]
   if(($t.Port -isnot [int] -and $t.Port -isnot [long]) -or $t.Port -ne 443 -or $t.TcpTestSucceeded -isnot [bool]){throw 'Invalid TCP observation'}
   if($t.InterfaceAlias -cne $r.InterfaceAlias -or $t.SourceAddress -ne $Topology.SourceIPv4){throw 'TCP path does not match inventory'}
   if($t.TcpTestSucceeded){$passed++}
  }
  $result.PathMatched=$true
  $result.Tcp=if($passed -eq 2){'PASS'}elseif($passed -eq 1){'MIXED'}else{'NOT_CONFIRMED'}
  $d=$Evidence.Dns
  if($d.Query -isnot [string] -or $d.Type -isnot [string]){throw 'Invalid DNS field type'}
  if($d.Query -ine 'www.microsoft.com' -or $d.Type -ne 'A' -or $d.DnsOnly -isnot [bool] -or -not $d.DnsOnly -or $d.NoHostsFile -isnot [bool] -or -not $d.NoHostsFile){throw 'DNS query metadata mismatch'}
  $valid=@($d.Answers | Where-Object {
   $parsed=$null
   if($_ -is [string] -and [Net.IPAddress]::TryParse($_,[ref]$parsed) -and $parsed.AddressFamily -eq 'InterNetwork' -and $parsed.ToString() -ceq $_){
    $b=$parsed.GetAddressBytes(); $b[0] -gt 0 -and $b[0] -ne 127 -and $b[0] -lt 224 -and -not ($b[0] -eq 169 -and $b[1] -eq 254)
   }else{$false}
  })
  if($valid.Count -gt 0){$result.Dns='PASS'}
  if($result.Tcp -eq 'PASS' -and $result.Dns -eq 'PASS'){$result.Status='OBSERVED_OK';$result.Reason='Both TCP probes match recorded IPv4 path; system DNS answered; freshness and interface-bound DNS not established'}
  else{$result.Status='INCONCLUSIVE';$result.Reason='Partial or unsuccessful probes do not establish local failure'}
 } catch {$result.Status='UNKNOWN';$result.Reason=$_.Exception.Message;$result.Tcp='UNKNOWN';$result.Dns='UNKNOWN';$result.PathMatched=$false}
 [pscustomobject]$result
}
Export-ModuleMember -Function Get-NetworkEvidence
