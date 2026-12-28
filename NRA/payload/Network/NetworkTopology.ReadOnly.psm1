# Pure inventory interpretation; never performs native queries or authorizes repair.
Set-StrictMode -Version Latest
function Test-Integer($Value){$Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint16] -or $Value -is [byte]}
function Read-IPv4($Value){
 if($Value -isnot [string]){throw 'IPv4 string required'}
 $addr=[Net.IPAddress]::Parse($Value)
 if($addr.AddressFamily -ne 'InterNetwork' -or $addr.ToString() -cne $Value){throw 'Noncanonical IPv4 address'}
 return $addr
}
function Get-NetworkTopology {
 [CmdletBinding()]param([Parameter(Mandatory)]$Report)
 $result=[ordered]@{Status='UNKNOWN';Reason='Incomplete inventory';InterfaceIndex=$null;InterfaceGuid=$null;InterfaceAlias=$null;Mode='UNKNOWN';IPv4='UNKNOWN';SourceIPv4=$null;Gateway=$null;Dns=@();ComplexTopology=$true;RepairAuthorized=$false}
 try {
  if($Report.ProbeVersion -ne '0.1-readonly' -or $Report.InventoryStatus -ne 'COLLECTED' -or @($Report.FailedSections).Count -ne 0){return [pscustomobject]$result}
  # Validate timestamp structure/duration; archived data is NOT live freshness evidence.
  $times=@()
  foreach($stamp in @($Report.StartedUTC,$Report.FinishedUTC)){
   if($stamp -is [datetime]){
    if($stamp.Kind -ne [DateTimeKind]::Utc){throw 'UTC timestamp required'}
    $times+=@([DateTimeOffset]$stamp)
   }else{
    if($stamp -isnot [string] -or $stamp -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$'){throw 'Invalid UTC timestamp'}
    $parsed=[DateTimeOffset]::MinValue
    if(-not [DateTimeOffset]::TryParse($stamp,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)){throw 'Invalid timestamp'}
    $times+=@($parsed)
   }
  }
  if($times[1] -lt $times[0] -or ($times[1]-$times[0]).TotalMinutes -gt 10){throw 'Invalid inventory duration'}
  if($Report.RepairAuthorized -isnot [bool] -or $Report.RepairAuthorized -or -not (Test-Integer $Report.MutationCommands) -or $Report.MutationCommands -ne 0){throw 'Unexpected report scope'}
  $sections=@{}
  foreach($s in $Report.Sections){
   if($s.Name -isnot [string] -or -not (Test-Integer $s.Count) -or $sections.ContainsKey($s.Name) -or $s.Status -ne 'OK' -or $s.Count -ne @($s.Rows).Count){throw 'Invalid section'}
   $sections[$s.Name]=@($s.Rows)
  }
  foreach($name in @('OS','Adapters','IPv4Interfaces','IPv4Addresses','IPv4Routes','IPv4DNS','IPv6Interfaces','IPv6DefaultRoutes')){if(-not $sections.ContainsKey($name)){throw 'Missing section'}}
  foreach($name in @('Adapters','IPv4Interfaces','IPv4Addresses','IPv4Routes','IPv4DNS','IPv6Interfaces','IPv6DefaultRoutes')){
   foreach($row in $sections[$name]){
    # IPv6 default routes are an ambiguity guard even if fields are missing.
    if($name -eq 'IPv6DefaultRoutes'){continue}
    if(-not (Test-Integer $row.InterfaceIndex) -or $row.InterfaceIndex -le 0){throw 'Invalid interface index'}
    switch($name){
     'Adapters' {if($row.HardwareInterface -isnot [bool] -or $row.Virtual -isnot [bool]){throw 'Invalid adapter flag'}}
     'IPv4Interfaces' {if(-not (Test-Integer $row.Dhcp) -or $row.Dhcp -notin @(0,1) -or -not (Test-Integer $row.ConnectionState) -or $row.ConnectionState -notin @(0,1)){throw 'Invalid interface enum'}}
     'IPv4Addresses' {if(-not (Test-Integer $row.AddressState) -or $row.AddressState -notin @(0,1,2,3,4) -or -not (Test-Integer $row.PrefixLength) -or $row.SkipAsSource -isnot [bool]){throw 'Invalid address field'}}
     'IPv4Routes' {if(-not (Test-Integer $row.State)){throw 'Invalid route state'}}
    }
   }
  }
  if($sections.OS.Count -ne 1 -or $sections.Count -ne 8){throw 'Unexpected inventory sections'}
  # Reject ambiguous adapter identities before selecting a candidate.
  $indices=@{};$guids=@{}
  foreach($adapter in $sections.Adapters){
   $identity=[guid]::Empty
   if($adapter.InterfaceGuid -isnot [string] -or -not [guid]::TryParse($adapter.InterfaceGuid,[ref]$identity) -or $identity -eq [guid]::Empty){throw 'Invalid adapter identity'}
   if($indices.ContainsKey([long]$adapter.InterfaceIndex) -or $guids.ContainsKey($identity.ToString())){throw 'Duplicate adapter identity'}
   $indices[[long]$adapter.InterfaceIndex]=$true;$guids[$identity.ToString()]=$true
  }
  # Loopback has no corresponding hardware adapter; ignore only its standard index and address.
  $loop=@($sections.IPv4Addresses | Where-Object { $_.InterfaceIndex -eq 1 -and $_.IPAddress -eq '127.0.0.1' })
  $active=@($sections.IPv4Interfaces | Where-Object { $_.ConnectionState -eq 1 -and -not ($_.InterfaceIndex -eq 1 -and $loop.Count -eq 1) })
  $default=@($sections.IPv4Routes | Where-Object DestinationPrefix -eq '0.0.0.0/0')
  if($active.Count -ne 1 -or $default.Count -gt 1 -or $sections.IPv6DefaultRoutes.Count -ne 0){$result.Status='AMBIGUOUS';$result.Reason='No unique connected IPv4 default path or IPv6 default route present';return [pscustomobject]$result}
  $i=$active[0];$r=if($default.Count -eq 1){$default[0]}else{$null}
  $ad=@($sections.Adapters | Where-Object InterfaceIndex -eq $i.InterfaceIndex)
  if($ad.Count -ne 1 -or ($null -ne $r -and ($r.InterfaceIndex -ne $i.InterfaceIndex -or $r.State -ne 0)) -or $ad[0].Status -ne 'Up' -or $ad[0].HardwareInterface -ne $true -or $ad[0].Virtual -ne $false){$result.Status='AMBIGUOUS';$result.Reason='Route and connected hardware adapter not uniquely matched';return [pscustomobject]$result}
  if($i.InterfaceAlias -isnot [string] -or [string]::IsNullOrWhiteSpace($i.InterfaceAlias) -or $ad[0].Name -cne $i.InterfaceAlias -or ($null -ne $r -and $r.InterfaceAlias -cne $i.InterfaceAlias)){throw 'Inconsistent interface alias'}
  $guid=[guid]::Parse([string]$ad[0].InterfaceGuid)
  if($guid -eq [guid]::Empty){throw 'Empty adapter GUID'}
  $ips=@($sections.IPv4Addresses | Where-Object InterfaceIndex -eq $i.InterfaceIndex)
  if(@($ips | Where-Object AddressState -eq 2).Count -gt 0){$result.Status='DUPLICATE_IP';$result.IPv4='DUPLICATE';$result.Reason='Duplicate address on candidate interface';return [pscustomobject]$result}
  foreach($a in $ips){if($a.InterfaceAlias -cne $i.InterfaceAlias){throw 'Address alias mismatch'}}
  if($null -eq $r){
   $result.Status='AMBIGUOUS';$result.Reason='No default IPv4 path; manual diagnosis only'
   if($i.Dhcp -eq 1 -and $ips.Count -eq 1 -and $ips[0].IPAddress -match '^169\.254\.'){
    $parsed=Read-IPv4 $ips[0].IPAddress
    if($parsed.AddressFamily -eq 'InterNetwork'){$result.IPv4='APIPA';$result.Mode='DHCP';$result.InterfaceIndex=$i.InterfaceIndex;$result.InterfaceGuid=$guid.ToString();$result.InterfaceAlias=$i.InterfaceAlias;$result.Reason='Observed DHCP link-local address without default route; no automatic repair'}
   }
   return [pscustomobject]$result
  }
  $preferred=@($ips | Where-Object { $_.AddressState -eq 4 -and $_.SkipAsSource -eq $false })
  if($preferred.Count -ne 1 -or $ips.Count -ne 1){$result.Status='AMBIGUOUS';$result.Reason='No unique preferred IPv4 source';return [pscustomobject]$result}
  $ip=Read-IPv4 $preferred[0].IPAddress;$gw=Read-IPv4 $r.NextHop
  if($ip.AddressFamily -ne 'InterNetwork' -or $gw.AddressFamily -ne 'InterNetwork' -or $preferred[0].PrefixLength -lt 1 -or $preferred[0].PrefixLength -gt 32){throw 'Invalid IPv4 values'}
  $b=$ip.GetAddressBytes();$g=$gw.GetAddressBytes()
  if($b[0] -eq 0 -or $b[0] -eq 127 -or $b[0] -ge 224 -or ($b[0] -eq 169 -and $b[1] -eq 254) -or $g[0] -eq 0 -or $g[0] -eq 127 -or $g[0] -ge 224 -or $ip.Equals($gw)){throw 'Unusable source or gateway'}
  # Off-subnet gateways can be intentional (on-link host route, tunnel). This
  # restricted selector cannot prove those configurations, so does not authorize them.
  $bits=[int]$preferred[0].PrefixLength
  $ipHostZero=$true;$ipHostOnes=$true;$gwHostZero=$true;$gwHostOnes=$true
  for($j=0;$j -lt 4;$j++){
   $take=[Math]::Min(8,[Math]::Max(0,$bits-8*$j));$mask=if($take -eq 0){0}else{(255 -shl (8-$take)) -band 255}
   if(($b[$j] -band $mask) -ne ($g[$j] -band $mask)){throw 'Off-subnet gateway requires additional route verification'}
   $hostMask=255 -bxor $mask
   if(($b[$j] -band $hostMask) -ne 0){$ipHostZero=$false}
   if(($b[$j] -band $hostMask) -ne $hostMask){$ipHostOnes=$false}
   if(($g[$j] -band $hostMask) -ne 0){$gwHostZero=$false}
   if(($g[$j] -band $hostMask) -ne $hostMask){$gwHostOnes=$false}
  }
  # /31 point-to-point networks have two usable addresses; /32 already fails distinct on-link gateway.
  if($bits -le 30 -and ($ipHostZero -or $ipHostOnes -or $gwHostZero -or $gwHostOnes)){throw 'Network or broadcast address cannot be the source or gateway'}
  $dns=@($sections.IPv4DNS | Where-Object InterfaceIndex -eq $i.InterfaceIndex)
  if($dns.Count -ne 1 -or $dns[0].InterfaceAlias -cne $i.InterfaceAlias){throw 'DNS inventory not unique'}
  foreach($server in $dns[0].ServerAddresses){[void](Read-IPv4 $server)}
  if($i.Dhcp -notin @(0,1)){throw 'Unknown DHCP enum'}
  $result.Status='CANDIDATE';$result.Reason='Unique default IPv4 path; connectivity not tested';$result.InterfaceIndex=$i.InterfaceIndex;$result.InterfaceGuid=$guid.ToString();$result.InterfaceAlias=$i.InterfaceAlias;$result.Mode= $(if($i.Dhcp -eq 1){'DHCP'}else{'STATIC'});$result.IPv4='VALID';$result.SourceIPv4=$ip.ToString();$result.Gateway=$gw.ToString();$result.Dns=@($dns[0].ServerAddresses)
  # Do not infer absence of VPN, special routes, persistent settings or other compartments.
  # ComplexTopology stays true until a separate live evidence layer can establish otherwise.
 } catch {$result.Status='UNKNOWN';$result.Reason='Invalid or incomplete inventory: '+$_.Exception.Message}
 [pscustomobject]$result
}
Export-ModuleMember -Function Get-NetworkTopology
