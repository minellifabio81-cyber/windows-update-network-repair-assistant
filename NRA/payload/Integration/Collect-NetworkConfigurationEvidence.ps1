# Read-only acquisition of selected local IPv4 persistent configuration; no replay.
[CmdletBinding()]param()
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required for this evidence export'}
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'Network/NetworkConfigurationEvidence.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $root 'Network/NetworkTopology.ReadOnly.psm1') -Force -ErrorAction Stop
. (Join-Path $PSScriptRoot 'NetworkConfigurationCapture.ps1')
try{
 Import-Module (Join-Path $PSScriptRoot 'BoundedReadProvider.psm1') -Force -ErrorAction Stop
 . (Join-Path $PSScriptRoot 'BoundedProfile.ps1')
 $profile=Get-BoundedNetworkProfile $root
 $assessment=Get-LocalDhcpProfileAssessment $profile ([DateTime]::UtcNow)
 $desktop=[Environment]::GetFolderPath('DesktopDirectory');if(-not [IO.Directory]::Exists($desktop)){throw 'Desktop unavailable'}
 $dest=Join-Path $desktop ('Network_ConfigurationEvidence_'+[guid]::NewGuid().ToString('N')+'.json')
 $export=Export-NetworkConfigurationEvidence $profile $dest
 [void](Import-NetworkConfigurationEvidence $dest $export.Sha256)
 Write-Host ('CONFIGURATION_EVIDENCE_EXPORTED '+$export.Path)
 Write-Host ('SHA256='+$export.Sha256)
 Write-Host ('DHCP: '+$assessment.Status+' | '+$assessment.Reason)
 Write-Host 'Evidence only: not restorable; no repair authorized; no network mutation.'
 exit 0
}catch{Write-Host ('BLOCKED: '+$_.Exception.Message);exit 2}
