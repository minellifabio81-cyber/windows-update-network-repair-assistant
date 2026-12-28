# Ordinary-user UAC handoff, synthetic deployment only. No repair authorization.
[CmdletBinding()]param([Parameter(Mandatory)][string]$ZipPath,[Parameter(Mandatory)][string]$ExpectedZipSha256,[Parameter(Mandatory)][string]$ExpectedBootstrapSha256,[Parameter(Mandatory)][string]$BootstrapPath,[switch]$SnapshotConfirmed)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function New-NraElevationCommand([string]$Zip,[string]$Bootstrap,[string]$ZipHash,[string]$BootstrapHash){
 foreach($h in @($ZipHash,$BootstrapHash)){if($h -cnotmatch '\A[0-9a-fA-F]{64}\z'){throw 'Independent SHA256 values required'}}
 # Data only: no caller path is inserted into the generated PowerShell grammar.
 $data=[ordered]@{Zip=$Zip;Bootstrap=$Bootstrap;ZipHash=$ZipHash;BootstrapHash=$BootstrapHash}
 $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $data -Compress)))
 $code=@'
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
try {
 $d=ConvertFrom-Json ([Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String('__DATA__')))
 $f=[IO.FileStream]::new([string]$d.Bootstrap,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try {
  if($f.Length -le 0 -or $f.Length -gt 262144){throw 'Bootstrap size invalid'}
  $b=[byte[]]::new([int]$f.Length);$o=0
  while($o -lt $b.Length){$n=$f.Read($b,$o,$b.Length-$o);if($n -le 0){throw 'Bootstrap truncated'};$o+=$n}
  if($f.ReadByte() -ne -1){throw 'Bootstrap changed'}
 } finally {$f.Dispose()}
 $sha=[Security.Cryptography.SHA256]::Create();try{$h=[BitConverter]::ToString($sha.ComputeHash($b)).Replace('-','')}finally{$sha.Dispose()}
 if($h -ine $d.BootstrapHash){throw 'Bootstrap SHA256 mismatch'}
 $text=[Text.UTF8Encoding]::new($false,$true).GetString($b).TrimStart([char]0xFEFF)
 & ([scriptblock]::Create($text)) -ZipPath ([string]$d.Zip) -ExpectedZipSha256 ([string]$d.ZipHash) -SnapshotConfirmed
 exit 0
} catch {[Console]::Out.WriteLine('ELEVATED_LAB_FAILED: '+$_.Exception.Message);exit 2}
'@
 $command=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code.Replace('__DATA__',$encoded)))
 if($command.Length -gt 20000){throw 'Elevation command too large'}
 return $command
}
function Get-NraElevationError($Exception){
 $e=$Exception;while($null -ne $e){if($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223){return 'UAC_CANCELLED'};$e=$e.InnerException};return 'UAC_LAUNCH_FAILED'
}
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required for UAC handoff'}
if(-not $SnapshotConfirmed){throw 'Snapshot confirmation required'}
$zip=[IO.Path]::GetFullPath($ZipPath);$bootstrap=[IO.Path]::GetFullPath($BootstrapPath)
if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $ExpectedZipSha256){throw 'ZIP SHA256 mismatch before UAC'}
if((Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash -ine $ExpectedBootstrapSha256){throw 'Bootstrap SHA256 mismatch before UAC'}
$encoded=New-NraElevationCommand $zip $bootstrap $ExpectedZipSha256 $ExpectedBootstrapSha256
$system=[Environment]::GetFolderPath('System');$exe=Join-Path $system 'WindowsPowerShell/v1.0/powershell.exe'
if(-not [IO.File]::Exists($exe)){throw 'System PowerShell unavailable'}
try{$child=& { $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand '+$encoded;$si.WorkingDirectory=$system;$si.UseShellExecute=$true;$si.Verb='runas';$p=[Diagnostics.Process]::Start($si);if($null -eq $p){throw 'No child process'};$p.WaitForExit();$p }}catch{$status=Get-NraElevationError $_.Exception;Write-Host $status;if($status -ceq 'UAC_CANCELLED'){exit 21};exit 2}
Write-Host ('ELEVATED_CHILD_EXIT='+$child.ExitCode)
if($child.ExitCode -ne 0){exit 2};Write-Host 'UAC_HANDOFF_OBSERVED; inspect native report; no repair authorization';exit 0
