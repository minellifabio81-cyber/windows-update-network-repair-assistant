# Read-only evidence contract for a future single-interface DHCP renewal.
# Neither an exported profile nor its digest authorizes a command or a rollback.
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'NetworkDhcpPlan.psm1') -Scope Local
function Test-Integral($v){$v -is [int] -or $v -is [long] -or $v -is [uint32] -or $v -is [uint16] -or $v -is [byte]}
function Read-Guid($v){$g=[guid]::Empty;if($v -isnot [string] -or -not [guid]::TryParse($v,[ref]$g) -or $g -eq [guid]::Empty){throw 'Invalid GUID'};$g.ToString()}
function Read-UTC($v){
 if($v -is [datetime]){if($v.Kind -ne [DateTimeKind]::Utc){throw 'UTC required'};return $v}
 if($v -isnot [string] -or $v -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$'){throw 'UTC required'}
 [DateTimeOffset]::Parse($v,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}
function Read-Digest($v){if($v -isnot [string] -or $v -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Invalid digest'};$v}
function Get-BytesDigest([byte[]]$Bytes){$h=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function Get-ProfileRows($Report,[string]$Name){$s=@($Report.Sections|Where-Object Name -ceq $Name);if($s.Count -ne 1 -or $s[0].Status -cne 'OK' -or -not (Test-Integral $s[0].Count) -or $s[0].Count -ne @($s[0].Rows).Count){throw "Invalid inventory section $Name"};$s[0].Rows}
function Get-CanonicalIPv4($v){if($v -isnot [string]){throw 'IPv4 string required'};$ip=$null;if(-not [Net.IPAddress]::TryParse($v,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $v){throw 'Invalid IPv4'};$ip.ToString()}
function Read-RegistryField($Fields,[string]$Name){
 $r=@($Fields|Where-Object Name -ceq $Name);if($r.Count -ne 1){throw "Missing or duplicated registry field $Name"}
 if($r[0].Present -isnot [bool]){throw 'Invalid registry presence'}
 if(-not $r[0].Present -and ($null -ne $r[0].Value -or $r[0].Kind -cne 'ABSENT')){throw 'Inconsistent absent registry field'}
 $r[0]
}
function Get-LocalDhcpProfileAssessment {
 [CmdletBinding()]param([Parameter(Mandatory)]$Profile,[Parameter(Mandatory)][datetime]$NowUtc)
 $result=[ordered]@{Status='BLOCKED';Reason='Evidence incomplete';InterfaceGuid=$null;InterfaceIndex=$null;WmiIndex=$null;RepairAuthorized=$false;Restorable=$false;NativeCertified=$false;MutationCommands=0}
 try{
  if($Profile.Schema -cne 'network-configuration-evidence/1' -or $Profile.RepairAuthorized -isnot [bool] -or $Profile.RepairAuthorized -or $Profile.Restorable -isnot [bool] -or $Profile.Restorable -or -not (Test-Integral $Profile.MutationCommands) -or $Profile.MutationCommands -ne 0){throw 'Invalid scope'}
  [void](Read-Digest $Profile.MachineBinding)
  if($NowUtc.Kind -ne [DateTimeKind]::Utc){throw 'UTC clock required'}
  $start=Read-UTC $Profile.StartedUTC;$end=Read-UTC $Profile.FinishedUTC;$boot=Read-UTC $Profile.BootUTC
  $istart=Read-UTC $Profile.Inventory.StartedUTC;$iend=Read-UTC $Profile.Inventory.FinishedUTC
  if($boot -gt $start -or $start -gt $istart -or $istart -gt $iend -or $iend -gt $end -or $end -gt $NowUtc -or ($end-$start).TotalSeconds -gt 120 -or ($NowUtc-$end).TotalSeconds -gt 60){throw 'Stale or inconsistent capture'}
  $plan=Get-NetworkDhcpPlan $Profile.Inventory
  if($plan.Status -cne 'CANDIDATE_ONLY' -or $plan.Action -cne 'RENEW'){throw 'No APIPA-only renewal candidate'}
  $idx=$plan.InterfaceIndex;$guid=Read-Guid $plan.InterfaceGuid
  $target=Read-Guid $Profile.TargetGuid
  if($target -cne $guid){throw 'Target identity mismatch'}
  if($Profile.RegistryCaptured -isnot [bool] -or -not $Profile.RegistryCaptured -or $Profile.PersistentRoutesCaptured -isnot [bool] -or -not $Profile.PersistentRoutesCaptured -or $Profile.WmiCaptured -isnot [bool] -or -not $Profile.WmiCaptured){throw 'Capture incomplete'}
  # Reject a second IP-enabled WMI configuration, including hidden or virtual paths.
  $configs=@($Profile.WmiConfigurations);if($configs.Count -ne 1){throw 'IP-enabled WMI configuration not unique'}
  $c=$configs[0]
  if((Read-Guid $c.SettingID) -cne $guid -or -not (Test-Integral $c.InterfaceIndex) -or $c.InterfaceIndex -ne $idx -or -not (Test-Integral $c.Index) -or $c.Index -lt 0 -or $c.Index -gt [uint32]::MaxValue -or $c.IPEnabled -isnot [bool] -or -not $c.IPEnabled -or $c.DHCPEnabled -isnot [bool] -or -not $c.DHCPEnabled){throw 'WMI identity or DHCP mismatch'}
  $addr=@(Get-ProfileRows $Profile.Inventory IPv4Addresses | Where-Object InterfaceIndex -eq $idx)
  if($addr.Count -ne 1){throw 'APIPA address not unique'}
  $w4=@();foreach($value in @($c.IPAddress)){if($value -isnot [string]){throw 'Invalid WMI address'};$ip=$null;if(-not [Net.IPAddress]::TryParse($value,[ref]$ip)){throw 'Invalid WMI address'};if($ip.AddressFamily -eq 'InterNetwork'){$w4+=@(Get-CanonicalIPv4 $value)}}
  if($w4.Count -ne 1 -or $w4[0] -cne $addr[0].IPAddress){throw 'WMI address differs from inventory'}
  if(@($c.DefaultIPGateway | Where-Object {$null -ne $_}).Count -ne 0){throw 'WMI gateway present'}
  if(@($Profile.PersistentRoutes | Where-Object {$null -ne $_}).Count -ne 0){throw 'Persistent IPv4 route present'}
  if($Profile.DnsPolicyObserved -isnot [bool] -or $Profile.DnsPolicyObserved){throw 'DNS policy present or unknown'}
  $fields=@($Profile.RegistryFields)
  $names=@('EnableDHCP','NameServer','DhcpNameServer','IPAddress','SubnetMask','DefaultGateway','DhcpIPAddress','DhcpSubnetMask','DhcpDefaultGateway','Domain','DhcpDomain','SearchList')
  if($fields.Count -ne $names.Count){throw 'Unexpected registry field count'}
  foreach($name in $names){[void](Read-RegistryField $fields $name)}
  $dh=Read-RegistryField $fields EnableDHCP
  if(-not $dh.Present -or $dh.Kind -cne 'DWord' -or -not (Test-Integral $dh.Value) -or $dh.Value -ne 1){throw 'Persistent DHCP not verified'}
  # Local static DNS and manually configured IP/gateway are out of scope.
  foreach($name in @('NameServer','Domain','SearchList')){$r=Read-RegistryField $fields $name;if($r.Present -and ($r.Kind -cne 'String' -or $r.Value -isnot [string] -or $r.Value.Length -ne 0)){throw "Manual or unknown setting: $name"}}
  foreach($name in @('IPAddress','SubnetMask','DefaultGateway')){
   $r=Read-RegistryField $fields $name
   if($r.Present){if($r.Kind -cne 'MultiString' -or $r.Value -isnot [array]){throw "Invalid persistent setting: $name"};foreach($v in $r.Value){if($v -isnot [string] -or $v -cnotin @('','0.0.0.0')){throw "Manual setting: $name"}}}
  }
  $result.Status='CANDIDATE_REVIEW';$result.Reason='APIPA and local DHCP evidence correlated; no execution or rollback authorized.';$result.InterfaceGuid=$guid;$result.InterfaceIndex=$idx;$result.WmiIndex=$c.Index
 }catch{$result.Reason=$_.Exception.Message}
 [pscustomobject]$result
}
function Export-NetworkConfigurationEvidence {
 [CmdletBinding()]param([Parameter(Mandatory)]$Profile,[Parameter(Mandatory)][string]$Path)
 if($Profile.Schema -cne 'network-configuration-evidence/1' -or $Profile.Restorable -isnot [bool] -or $Profile.Restorable -or $Profile.RepairAuthorized -isnot [bool] -or $Profile.RepairAuthorized -or -not (Test-Integral $Profile.MutationCommands) -or $Profile.MutationCommands -ne 0){throw 'Invalid evidence scope'}
 [void](Read-Digest $Profile.MachineBinding)
 $enc=[Text.UTF8Encoding]::new($true,$true);$text=(ConvertTo-Json -InputObject $Profile -Depth 24)+"`r`n";$text=$text -replace '(?<!\r)\n',"`r`n"
 if($text.Contains([char]0) -or $text.Contains([char]0xfffd) -or $text.Contains([char]0xfeff)){throw 'Invalid evidence text'}
 $bytes=[byte[]]($enc.GetPreamble()+$enc.GetBytes($text));if($bytes.Length -gt 4194304){throw 'Evidence too large'}
 $digest=Get-BytesDigest $bytes;$f=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
 if((Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $digest){throw 'Evidence digest mismatch'}
 [pscustomobject]@{Path=$Path;Sha256=$digest;Restorable=$false;RepairAuthorized=$false}
}
function Import-NetworkConfigurationEvidence {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$ExpectedSha256)
 [void](Read-Digest $ExpectedSha256)
 $info=[IO.FileInfo]::new($Path);if($info.Length -lt 5 -or $info.Length -gt 4194304 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe evidence file'}
 $b=[IO.File]::ReadAllBytes($Path);if($b.Length -lt 5 -or $b.Length -gt 4194304 -or (Get-BytesDigest $b) -cne $ExpectedSha256){throw 'Evidence digest mismatch'}
 if($b[0] -ne 239 -or $b[1] -ne 187 -or $b[2] -ne 191){throw 'UTF-8 BOM required'}
 $s=[Text.UTF8Encoding]::new($false,$true).GetString($b,3,$b.Length-3)
 if($s.Contains([char]0) -or $s.Contains([char]0xfffd) -or $s.Contains([char]0xfeff) -or $s -match '(?<!\r)\n|\r(?!\n)' -or -not $s.EndsWith("`r`n")){throw 'Invalid evidence text'}
 $p=ConvertFrom-Json -InputObject $s -ErrorAction Stop
 if($p.Schema -cne 'network-configuration-evidence/1' -or $p.Restorable -isnot [bool] -or $p.Restorable -or $p.RepairAuthorized -isnot [bool] -or $p.RepairAuthorized -or -not (Test-Integral $p.MutationCommands) -or $p.MutationCommands -ne 0){throw 'Invalid evidence scope'}
 [void](Read-Digest $p.MachineBinding);$p
}
function Compare-NetworkConfigurationEvidence {
 [CmdletBinding()]param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)]$After)
 $r=[ordered]@{Status='BLOCKED';Reason='Evidence not comparable';PersistentDifferences=@();ObservedLeaseDifferences=@();RebootObserved=$false;Restorable=$false;RepairAuthorized=$false;MutationCommands=0}
 try{
  foreach($p in @($Before,$After)){
   if($p.Schema -cne 'network-configuration-evidence/1' -or $p.Restorable -isnot [bool] -or $p.Restorable -or $p.RepairAuthorized -isnot [bool] -or $p.RepairAuthorized -or -not (Test-Integral $p.MutationCommands) -or $p.MutationCommands -ne 0){throw 'Invalid evidence scope'}
   [void](Read-Digest $p.MachineBinding);$guid=Read-Guid $p.TargetGuid
   $start=Read-UTC $p.StartedUTC;$end=Read-UTC $p.FinishedUTC;$boot=Read-UTC $p.BootUTC
   if($boot -gt $start -or $start -gt (Read-UTC $p.Inventory.StartedUTC) -or (Read-UTC $p.Inventory.StartedUTC) -gt (Read-UTC $p.Inventory.FinishedUTC) -or (Read-UTC $p.Inventory.FinishedUTC) -gt $end -or ($end-$start).TotalSeconds -gt 120){throw 'Inconsistent capture timestamps'}
   if($p.RegistryCaptured -isnot [bool] -or -not $p.RegistryCaptured -or $p.PersistentRoutesCaptured -isnot [bool] -or -not $p.PersistentRoutesCaptured -or $p.WmiCaptured -isnot [bool] -or -not $p.WmiCaptured -or $p.DnsPolicyObserved -isnot [bool]){throw 'Capture incomplete'}
   if($p.Inventory.ProbeVersion -cne '0.1-readonly' -or $p.Inventory.InventoryStatus -cne 'COLLECTED' -or @($p.Inventory.FailedSections).Count -ne 0 -or @($p.Inventory.Sections).Count -ne 8 -or $p.Inventory.RepairAuthorized -isnot [bool] -or $p.Inventory.RepairAuthorized -or -not (Test-Integral $p.Inventory.MutationCommands) -or $p.Inventory.MutationCommands -ne 0){throw 'Inventory incomplete or outside scope'}
   foreach($section in @('OS','Adapters','IPv4Interfaces','IPv4Addresses','IPv4Routes','IPv4DNS','IPv6Interfaces','IPv6DefaultRoutes')){[void]@(Get-ProfileRows $p.Inventory $section)}
   $adapter=@(Get-ProfileRows $p.Inventory Adapters|Where-Object {(Read-Guid $_.InterfaceGuid) -ceq $guid});if($adapter.Count -ne 1 -or -not (Test-Integral $adapter[0].InterfaceIndex)){throw 'Adapter identity not unique'}
   $c=@($p.WmiConfigurations);if($c.Count -ne 1 -or (Read-Guid $c[0].SettingID) -cne $guid -or -not (Test-Integral $c[0].Index) -or -not (Test-Integral $c[0].InterfaceIndex) -or $c[0].InterfaceIndex -ne $adapter[0].InterfaceIndex -or $c[0].DHCPEnabled -isnot [bool] -or $c[0].IPEnabled -isnot [bool] -or -not $c[0].IPEnabled){throw 'WMI identity not unique'}
   $names=@('EnableDHCP','NameServer','DhcpNameServer','IPAddress','SubnetMask','DefaultGateway','DhcpIPAddress','DhcpSubnetMask','DhcpDefaultGateway','Domain','DhcpDomain','SearchList')
   if(@($p.RegistryFields).Count -ne $names.Count){throw 'Registry capture incomplete'}
   foreach($name in $names){$v=Read-RegistryField $p.RegistryFields $name;if($v.Present){switch -CaseSensitive ($v.Kind){'String'{if($v.Value -isnot [string]){throw 'Registry string invalid'}} 'MultiString'{if($v.Value -isnot [array]){throw 'Registry array invalid'};foreach($s in $v.Value){if($s -isnot [string]){throw 'Registry array item invalid'}}} 'DWord'{if(-not (Test-Integral $v.Value)){throw 'Registry number invalid'}} default{throw 'Registry type unsupported'}}}}
  }
  if($Before.MachineBinding -cne $After.MachineBinding -or (Read-Guid $Before.TargetGuid) -cne (Read-Guid $After.TargetGuid)){throw 'Machine or target differs'}
  if((Read-UTC $After.StartedUTC) -le (Read-UTC $Before.FinishedUTC)){throw 'Evidence order invalid'}
  $r.RebootObserved=(Read-UTC $Before.BootUTC) -ne (Read-UTC $After.BootUTC)
  if((Read-UTC $After.BootUTC) -lt (Read-UTC $Before.BootUTC)){throw 'Boot time reversed'}
  $pDiff=@();$leaseDiff=@()
  foreach($name in @('EnableDHCP','NameServer','IPAddress','SubnetMask','DefaultGateway','Domain','SearchList','DhcpNameServer','DhcpIPAddress','DhcpSubnetMask','DhcpDefaultGateway','DhcpDomain')){
   $a=Read-RegistryField $Before.RegistryFields $name;$b=Read-RegistryField $After.RegistryFields $name
   $aKey=ConvertTo-Json -InputObject @($a.Present,$a.Kind,$a.Value) -Compress -Depth 8;$bKey=ConvertTo-Json -InputObject @($b.Present,$b.Kind,$b.Value) -Compress -Depth 8
   if($aKey -cne $bKey){if($name.StartsWith('Dhcp')){$leaseDiff+=@($name)}else{$pDiff+=@($name)}}
  }
  $a=$Before.WmiConfigurations[0];$b=$After.WmiConfigurations[0]
  if($a.Index -ne $b.Index -or $a.InterfaceIndex -ne $b.InterfaceIndex){throw 'Adapter index changed: manual review'}
  if($a.DHCPEnabled -ne $b.DHCPEnabled){$pDiff+=@('WMI.DHCPEnabled')}
  if($Before.DnsPolicyObserved -ne $After.DnsPolicyObserved){$pDiff+=@('DnsPolicyObserved')}
  foreach($field in @('IPAddress','DefaultIPGateway','IPSubnet','DNSServerSearchOrder','DHCPServer','DNSDomain','DNSDomainSuffixSearchOrder','IPConnectionMetric')){
   $pa=$a.PSObject.Properties[$field];$pb=$b.PSObject.Properties[$field]
   if(($null -eq $pa) -ne ($null -eq $pb)){throw 'WMI evidence fields differ'}
   if($null -ne $pa -and (ConvertTo-Json -InputObject $pa.Value -Compress -Depth 8) -cne (ConvertTo-Json -InputObject $pb.Value -Compress -Depth 8)){$leaseDiff+=@('WMI.'+$field)}
  }
  $aRoutes=@($Before.PersistentRoutes|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
  $bRoutes=@($After.PersistentRoutes|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
  if((ConvertTo-Json -InputObject $aRoutes -Compress) -cne (ConvertTo-Json -InputObject $bRoutes -Compress)){$pDiff+=@('PersistentRoutes')}
  # Include full recorded interface settings (not the ephemeral address/route state).
  foreach($name in @('OS','Adapters','IPv4Interfaces','IPv6Interfaces')){
   $aRows=@(Get-ProfileRows $Before.Inventory $name|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
   $bRows=@(Get-ProfileRows $After.Inventory $name|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
   if((ConvertTo-Json -InputObject $aRows -Compress) -cne (ConvertTo-Json -InputObject $bRows -Compress)){$pDiff+=@('Inventory.'+$name)}
  }
  foreach($name in @('IPv4Addresses','IPv4Routes','IPv4DNS','IPv6DefaultRoutes')){
   $aRows=@(Get-ProfileRows $Before.Inventory $name|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
   $bRows=@(Get-ProfileRows $After.Inventory $name|ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 8}|Sort-Object -CaseSensitive)
   if((ConvertTo-Json -InputObject $aRows -Compress) -cne (ConvertTo-Json -InputObject $bRows -Compress)){$leaseDiff+=@('Inventory.'+$name)}
  }
  $r.PersistentDifferences=$pDiff;$r.ObservedLeaseDifferences=$leaseDiff
  if($pDiff.Count -gt 0){$r.Status='PERSISTENT_DIFFERENCE_REVIEW';$r.Reason='Recorded settings differ; attribution and restoration not established.'}
  elseif($leaseDiff.Count -gt 0){$r.Status='LEASE_DIFFERENCE_REVIEW';$r.Reason='Recorded persistent settings unchanged; observed lease state differs. No replay of old lease.'}
  else{$r.Status='RECORDED_SETTINGS_UNCHANGED';$r.Reason='Compared fields unchanged; this is not full network equivalence or rollback certification.'}
 }catch{$r.Reason=$_.Exception.Message}
 [pscustomobject]$r
}
function Get-NetworkDhcpMethodResult {
 [CmdletBinding()]param([AllowNull()]$ReturnValue)
 $r=[ordered]@{Status='UNKNOWN_REVIEW';ReturnValue=$null;CommandReported=$false;RebootRequired=$null;RecoveryCertified=$false;UnlockAuthorized=$false;RetryAuthorized=$false}
 if((Test-Integral $ReturnValue) -and $ReturnValue -ge 0 -and $ReturnValue -le [uint32]::MaxValue){
  $r.ReturnValue=[uint32]$ReturnValue
  switch($r.ReturnValue){0{$r.Status='COMMAND_REPORTED_REVIEW';$r.CommandReported=$true;$r.RebootRequired=$false} 1{$r.Status='PENDING_REBOOT';$r.CommandReported=$true;$r.RebootRequired=$true} default{$r.Status='COMMAND_ERROR_REVIEW'}}
 }
 [pscustomobject]$r
}
function Test-NetworkDhcpCandidateUnchanged {
 [CmdletBinding()]param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)]$Current,[Parameter(Mandatory)][datetime]$NowUtc)
 try{
  $a=Get-LocalDhcpProfileAssessment $Before $NowUtc;$b=Get-LocalDhcpProfileAssessment $Current $NowUtc
  if($a.Status -cne 'CANDIDATE_REVIEW' -or $b.Status -cne 'CANDIDATE_REVIEW' -or $a.InterfaceGuid -cne $b.InterfaceGuid -or $a.InterfaceIndex -ne $b.InterfaceIndex -or $a.WmiIndex -ne $b.WmiIndex){return $false}
  if((Read-UTC $Current.StartedUTC) -le (Read-UTC $Before.FinishedUTC)){return $false}
  foreach($field in @('MachineBinding','BootUTC','TargetGuid','RegistryFields','PersistentRoutes','WmiConfigurations','DnsPolicyObserved')){
   if((ConvertTo-Json -InputObject $Before.$field -Compress -Depth 24) -cne (ConvertTo-Json -InputObject $Current.$field -Compress -Depth 24)){return $false}
  }
  if((ConvertTo-Json -InputObject $Before.Inventory.Sections -Compress -Depth 24) -cne (ConvertTo-Json -InputObject $Current.Inventory.Sections -Compress -Depth 24)){return $false}
  return $true
 }catch{return $false}
}
Export-ModuleMember -Function Get-LocalDhcpProfileAssessment,Export-NetworkConfigurationEvidence,Import-NetworkConfigurationEvidence,Compare-NetworkConfigurationEvidence,Get-NetworkDhcpMethodResult,Test-NetworkDhcpCandidateUnchanged
