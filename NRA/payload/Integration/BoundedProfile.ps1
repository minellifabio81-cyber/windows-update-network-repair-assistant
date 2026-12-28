# Read-only profile capture, no live CIM objects leave the worker.
function Get-BoundedNetworkProfile([string]$Root){
 Invoke-BoundedReadProvider -Timeout 120 -Arguments @($Root) -Block {
  param($PackageRoot)
  Import-Module (Join-Path $PackageRoot 'Network/NetworkTopology.ReadOnly.psm1') -Force -ErrorAction Stop
  . (Join-Path $PackageRoot 'Integration/NetworkConfigurationCapture.ps1')
  $capture=Get-NativeNetworkConfigurationProfile {
   $raw=@(& (Join-Path $PackageRoot 'Network/NetworkInventory_ReadOnly.ps1'))
   if($LASTEXITCODE -ne 0 -or $raw.Count -ne 1){throw 'Inventory unavailable'}
   ConvertFrom-Json -InputObject ([string]$raw[0])
  }
  $capture.Profile
 }
}
