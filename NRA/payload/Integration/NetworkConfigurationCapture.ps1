# Query the store without AddressFamily: Windows 5.1 can report ObjectNotFound for an empty filtered store.
# A failed unfiltered query is never converted to an empty store.
function Get-NativePersistentIPv4Routes {
 $rows=@(Get-NetRoute -PolicyStore PersistentStore -ErrorAction Stop)
 $ipv4=@()
 foreach($row in $rows){
  if($null -eq $row -or $null -eq $row.PSObject.Properties['AddressFamily']){throw 'Missing persistent route address family'}
  switch -CaseSensitive ([string]$row.AddressFamily){
   {$_ -cin @('IPv4','2')} { $ipv4+=@($row | Select-Object InterfaceIndex,InterfaceAlias,DestinationPrefix,NextHop,RouteMetric,Protocol); break }
   {$_ -cin @('IPv6','23')} { break }
   default {throw 'Unknown persistent route address family'}
  }
 }
 $ipv4
}
function Read-LocalRegistryFields([string]$Path,[string[]]$Names){
 $k=Get-Item -LiteralPath $Path -ErrorAction Stop
 try{foreach($n in $Names){$present=$k.GetValueNames() -contains $n;if($present){[pscustomobject]@{Name=$n;Present=$true;Kind=$k.GetValueKind($n).ToString();Value=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}}else{[pscustomobject]@{Name=$n;Present=$false;Kind='ABSENT';Value=$null}}}}finally{$k.Dispose()}
}
function Get-NativeNetworkConfigurationProfile([scriptblock]$InventoryProvider){
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 $start=[DateTime]::UtcNow
 $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
 $machine=(Read-LocalRegistryFields 'HKLM:\SOFTWARE\Microsoft\Cryptography' @('MachineGuid'))
 $id=[guid]::Empty
 if(-not $machine.Present -or $machine.Kind -cne 'String' -or -not [guid]::TryParse([string]$machine.Value,[ref]$id) -or $id -eq [guid]::Empty){throw 'Machine binding unavailable'}
 $h=[Security.Cryptography.SHA256]::Create();try{$binding=([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::ASCII.GetBytes('WURA-NETWORK-1:'+ $id.ToString())))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
 # The raw machine GUID is never written to the export.
 $inventory=& $InventoryProvider
 if($null -eq $inventory -or $inventory -is [array] -or $inventory.InventoryStatus -cne 'COLLECTED'){throw 'Inventory unavailable'}
 $topology=Get-NetworkTopology $inventory
 if($null -eq $topology.InterfaceGuid){throw ('No uniquely identified target; status='+$topology.Status+'; reason='+$topology.Reason+'; no configuration evidence exported')}
 $guid=[guid]::Parse($topology.InterfaceGuid).ToString('B').ToUpperInvariant()
 $instances=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)
 $configs=@($instances | Select-Object Index,InterfaceIndex,SettingID,IPEnabled,DHCPEnabled,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPServer,DNSDomain,DNSDomainSuffixSearchOrder,IPConnectionMetric)
 $fields=@(Read-LocalRegistryFields ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$guid) @('EnableDHCP','NameServer','DhcpNameServer','IPAddress','SubnetMask','DefaultGateway','DhcpIPAddress','DhcpSubnetMask','DhcpDefaultGateway','Domain','DhcpDomain','SearchList'))
 $routes=@(Get-NativePersistentIPv4Routes)
 $dnsPolicy=$false
 foreach($path in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig')){
  if(Test-Path -LiteralPath $path -ErrorAction Stop){$k=Get-Item -LiteralPath $path -ErrorAction Stop;try{if($k.ValueCount -gt 0 -or $k.SubKeyCount -gt 0){$dnsPolicy=$true}}finally{$k.Dispose()}}
 }
 $end=[DateTime]::UtcNow
 $profile=[pscustomobject][ordered]@{Schema='network-configuration-evidence/1';StartedUTC=$start.ToString('o');FinishedUTC=$end.ToString('o');BootUTC=$os.LastBootUpTime.ToUniversalTime().ToString('o');MachineBinding=$binding;TargetGuid=$guid;RegistryCaptured=$true;PersistentRoutesCaptured=$true;WmiCaptured=$true;DnsPolicyObserved=$dnsPolicy;RegistryFields=$fields;PersistentRoutes=$routes;WmiConfigurations=$configs;Inventory=$inventory;Restorable=$false;RepairAuthorized=$false;MutationCommands=0}
 [pscustomobject]@{Profile=$profile;Instances=$instances}
}
