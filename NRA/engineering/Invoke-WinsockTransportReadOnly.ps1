# Non-elevated bounded parent. New report is outside the protected production payload.
[CmdletBinding()]param()
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -cne 'AMD64'){throw 'Windows PowerShell 5.1 AMD64 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required; no UAC'}
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$root=Split-Path $PSScriptRoot -Parent
$worker=Join-Path $PSScriptRoot 'Collect-WinsockTransport.ps1'
$src=Join-Path $PSScriptRoot 'NraTransportCatalog.cs'
$modulePath=Join-Path $root 'payload\Integration\BoundedNativeCapture.psm1'
$expected=@{
 'Collect-WinsockTransport.ps1'='454043c7722c67da29efacda47848024a44655250a5f76b1fdcdb96ae2ce76f2'
 'NraTransportCatalog.cs'='8c7e8aee2cc82f0d4cfe11e7a58c91a400401ee2e824322760509bc87db01375'
 'BoundedNativeCapture.psm1'='4c8c27e3c831637e4d94eade786bd292e3d5904eb9e89fd6d4dfc8e43485478b'
}
foreach($path in @($worker,$src,$modulePath)){
 $file=[IO.FileInfo]::new($path);if(!$file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe or missing engineering source'}
 $dir=$file.Directory;while($null -ne $dir){if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe engineering ancestor'};$dir=$dir.Parent}
 if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected[$file.Name]){throw ('Engineering source SHA mismatch: '+$file.Name)}
}
$mod=Import-Module -Name $modulePath -Force -PassThru -ErrorAction Stop
$system=[Environment]::GetFolderPath('System');$exe=Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
if([IO.File]::GetAttributes($exe) -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe system PowerShell'}
$code=@'
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';try{$env:PSModulePath=Join-Path $PSHOME 'Modules';$output=@(& $env:NRA_ENGINEERING_WORKER);if($output.Count -ne 1 -or $output[0] -isnot [string]){throw 'Unexpected worker output'};$bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($output[0]);[Console]::OpenStandardOutput().Write($bytes,0,$bytes.Length);exit 0}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 2}
'@
$si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code));$si.WorkingDirectory=$system;$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true;$si.EnvironmentVariables['NRA_ENGINEERING_WORKER']=$worker
$o=[IO.MemoryStream]::new();$e=[IO.MemoryStream]::new()
try{
 $r=& $mod {param($a,$b,$c) Invoke-BoundedNativeProcess -StartInfo $a -Stdout $b -Stderr $c -TimeoutSeconds 60 -MaxBytes 8388608} $si $o $e
 if($r.ExitCode -ne 0 -or $r.StderrBytes -ne 0 -or $r.StdoutBytes -le 0){throw ('Collector refused or incomplete; RC='+$r.ExitCode+' stderr='+[Text.Encoding]::UTF8.GetString($e.ToArray()))}
 $bytes=$o.ToArray();$json=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)|ConvertFrom-Json -ErrorAction Stop
 if($json.Schema -cne 'nra-winsock-transport/1' -or $json.Scope -cne 'TRANSPORT_ONLY_READ_ONLY' -or $json.SourceSHA256 -cne $expected['NraTransportCatalog.cs'] -or $json.TwoObservationsEqual -isnot [bool] -or !$json.TwoObservationsEqual -or $json.MutationCommands -ne 0){throw 'Invalid collector protocol'}
 foreach($flag in 'NativeRepairCertified','BackupCertified','RetryAuthorized','UnlockAuthorized'){if($json.$flag -isnot [bool] -or $json.$flag){throw 'Unexpected authority flag'}}
 foreach($arch in 64,32){if(@($json.Rows|Where-Object Architecture -eq $arch).Count -lt 1){throw 'Missing catalog architecture'}}
 $file=Join-Path $root ('NRA_WinsockTransport_'+[guid]::NewGuid().ToString('N')+'.json')
 $stream=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
 Write-Host ('TRANSPORT_READ_ONLY_OBSERVED Rows='+@($json.Rows).Count+' SHA256='+(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant())
 Write-Host ('Report privato: '+$file);Write-Host 'Nessun reset, nessuna autorizzazione, nessuna certificazione di backup.'
}finally{$o.Dispose();$e.Dispose()}
