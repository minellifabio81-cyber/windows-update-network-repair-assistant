# Read-only engineering observation. Do not run elevated. No reset.
[CmdletBinding()]param()
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -cne 'AMD64'){throw 'Windows PowerShell 5.1 AMD64 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required'}
# Use fixed system module search path. The source must come from the verified engineering ZIP.
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$src=Join-Path $PSScriptRoot 'NraTransportCatalog.cs'
$hash=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
Add-Type -Path $src -ErrorAction Stop
$base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
try{$key=$base.OpenSubKey('SOFTWARE\Microsoft\Cryptography');if(!$key){throw 'Machine binding unavailable'};try{$id=[guid]$key.GetValue('MachineGuid')}finally{$key.Dispose()};$os=$base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion');if(!$os){throw 'Build unavailable'};try{$build=[string]$os.GetValue('CurrentBuildNumber');if($os.GetValue('InstallationType') -cne 'Client' -or $build -cnotmatch '^[1-9][0-9]{4}$'){throw 'Unsupported host'}}finally{$os.Dispose()}}finally{$base.Dispose()}
if($id -eq [guid]::Empty){throw 'Invalid machine binding'}
$sha=[Security.Cryptography.SHA256]::Create();try{$binding=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('NRA-TRANSPORT/1:'+ $id.ToString('D')))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
$a=[NraEngineering.TransportCatalog]::Observe();$b=[NraEngineering.TransportCatalog]::Observe()
$ja=ConvertTo-Json -InputObject @($a) -Depth 8 -Compress;$jb=ConvertTo-Json -InputObject @($b) -Depth 8 -Compress
if($ja -cne $jb){throw 'Catalog observations differ; no stable evidence'}
if((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash){throw 'Source changed during observation'}
$r=[ordered]@{Schema='nra-winsock-transport/1';Scope='TRANSPORT_ONLY_READ_ONLY';MachineBinding=$binding;Build=$build;CollectedUtc=[datetime]::UtcNow.ToString('o');SourceSHA256=$hash;TwoObservationsEqual=$true;Rows=@($a);NativeRepairCertified=$false;BackupCertified=$false;RetryAuthorized=$false;UnlockAuthorized=$false;MutationCommands=0}
# JSON only; stdout not interpreted as authorization. Store locally as private evidence.
ConvertTo-Json -InputObject $r -Depth 9
