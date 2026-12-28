$Root=Split-Path $PSScriptRoot -Parent
$ErrorActionPreference='Stop'
. (Join-Path $Root 'Integration/NetworkConfigurationCapture.ps1')
$script:rows=@();$script:mode='OK';$script:pass=0;$script:fail=0
function Get-NetRoute { [CmdletBinding()]param([string]$PolicyStore,[string]$AddressFamily)
 if($PolicyStore -cne 'PersistentStore' -or $PSBoundParameters.ContainsKey('AddressFamily') -or $ErrorActionPreference -ne 'Stop'){throw 'Invalid native query'}
 if($script:mode -eq 'ERROR'){Write-Error 'Provider failed';return}
 $script:rows
}
function Check($name,$ok){if($ok){$script:pass++;"PASS $name"}else{$script:fail++;"FAIL $name"}}
function Route($af){[pscustomobject]@{AddressFamily=$af;InterfaceIndex=4;InterfaceAlias='Test';DestinationPrefix='0.0.0.0/0';NextHop='192.0.2.1';RouteMetric=7;Protocol=3}}
function Blocked {try{$null=@(Get-NativePersistentIPv4Routes);return $false}catch{return $true}}
Check 'empty_store' (@(Get-NativePersistentIPv4Routes).Count -eq 0)
$script:rows=@((Route 2),(Route 23));$r=@(Get-NativePersistentIPv4Routes);Check 'mixed_numeric' ($r.Count -eq 1 -and $r[0].RouteMetric -eq 7)
$script:rows=@((Route 'IPv4'),(Route 'IPv6'));Check 'mixed_named' (@(Get-NativePersistentIPv4Routes).Count -eq 1)
$script:rows=@((Route ([Net.Sockets.AddressFamily]::InterNetwork)),(Route ([Net.Sockets.AddressFamily]::InterNetworkV6)))
# CDXML enum names IPv4/IPv6 are expected, not System.Net socket enum names.
Check 'unknown_enum_rejected' (Blocked)
$script:rows=@((Route 'IPv6'));Check 'ipv6_only' (@(Get-NativePersistentIPv4Routes).Count -eq 0)
$script:rows=@((Route 'UNKNOWN'));Check 'unknown_family' (Blocked)
$script:rows=@([pscustomobject]@{InterfaceIndex=4});Check 'missing_family' (Blocked)
$script:rows=@((Route $null));Check 'null_family' (Blocked)
$script:rows=@((Route 'IPv4'),(Route 'UNKNOWN'));Check 'partial_result_rejected' (Blocked)
$script:rows=@();$script:mode='ERROR';Check 'provider_error_not_empty' (Blocked)
"TOTAL=$($script:pass+$script:fail) PASS=$script:pass FAIL=$script:fail";if($script:fail){exit 1};exit 0
