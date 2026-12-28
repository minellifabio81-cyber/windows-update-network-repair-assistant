# Read-only Windows VM smoke checks. No elevation, restore point, reset, or session unlock.
[CmdletBinding()]param()
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){Write-Host 'BLOCKED: Windows PowerShell 5.1 x64 required';exit 20}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Host 'BLOCKED: run as ordinary user';exit 21}
$root=Split-Path $PSScriptRoot -Parent
try{
 Import-Module (Join-Path $root 'Integration/PackageIntegrity.psm1') -Force
 $integrity=Confirm-PackageIntegrity $root
 Import-Module (Join-Path $root 'Integration/BoundedReadProvider.psm1') -Force
 $desktop=[Environment]::GetFolderPath('DesktopDirectory');if(-not [IO.Directory]::Exists($desktop)){throw 'Desktop unavailable'}
 $report=Join-Path $desktop ('NRA_WindowsReadOnly_'+[guid]::NewGuid().ToString('N')+'.json')
 $results=New-Object 'System.Collections.Generic.List[object]'
 function Record([string]$Name,[string]$Status,$Data){$results.Add([pscustomobject]@{Name=$Name;Status=$Status;Data=$Data});Write-Host ($Name+': '+$Status)}
 function Get-NativeCheckStatus([string]$Operation,$Native){
  # Reject inconsistent or missing flags, including string values such as "false".
  if($null -eq $Native -or $Native.Operation -cne $Operation){return 'FAIL'}
  foreach($flag in @('RepairCertified','UnlockAuthorized','RetryAuthorized','BackupCertified')){
   if($Native.$flag -isnot [bool] -or $Native.$flag){return 'FAIL'}
  }
  if($Native.ContentPresent -isnot [bool] -or $Native.ExitCode -isnot [int] -or $Native.ExitCode -ne 0 -or $Native.StderrBytes -ne 0){return 'FAIL'}
  if($Native.Status -ceq 'OBSERVED_READ_ONLY' -and $Native.ContentPresent -and $Native.StdoutBytes -gt 0){return 'PASS'}
  if(-not $Native.ContentPresent){
   if($Operation -ceq 'WINSOCK_DUMP' -and $Native.Status -ceq 'NATIVE_EMPTY_DUMP'){return 'REVIEW_REQUIRED'}
   if($Operation -cne 'WINSOCK_DUMP' -and $Native.Status -ceq 'REVIEW_REQUIRED'){return 'REVIEW_REQUIRED'}
  }
  return 'FAIL'
 }
 function Run-Check([string]$Name,[string]$Path,[string]$Invocation,[int]$Timeout,[int[]]$ExpectedRc,[string]$Marker){
  try{
   $r=Invoke-BoundedReadProvider -Timeout $Timeout -Arguments @($Path,$Invocation) -Block {
    param($Path,$Invocation)
    $arguments=@{}
    switch -CaseSensitive ($Invocation){
     'Simulation' {$arguments.Mode='Simulation'}
     'EncodingTest' {$arguments.Mode='EncodingTest'}
     'Diagnosis' {$arguments.Mode='Diagnosis'}
     'ExecuteLab' {$arguments.ExecuteLab=$true}
     'None' {}
     default {throw 'Unknown fixed invocation'}
    }
    $global:LASTEXITCODE=999
    $lines=New-Object 'System.Collections.Generic.List[string]'
    $failure=$null
    try{& $Path @arguments *>&1 | ForEach-Object {$lines.Add([string]$_)}}catch{$failure=[pscustomobject]@{Message=$_.Exception.Message;ErrorId=$_.FullyQualifiedErrorId;Position=$_.InvocationInfo.PositionMessage}}
    [pscustomobject]@{RC=$LASTEXITCODE;Lines=@($lines.ToArray());Failure=$failure}
   }
   $ok=($null -eq $r.Failure) -and ($r.RC -is [int] -or $r.RC -is [long]) -and $r.RC -in $ExpectedRc -and [bool](@($r.Lines|Where-Object {$_ -like $Marker}).Count)
   $status='FAIL'
   if($ok){
    $status='PASS'
    if($Invocation -ceq 'Diagnosis'){
     # RC 2 is an inconclusive diagnosis, not evidence of healthy connectivity.
     if($r.RC -eq 2){$status='REVIEW_REQUIRED'}
     elseif(-not ('RETE OPERATIVA nei controlli eseguiti. Nessun intervento consigliato.' -cin $r.Lines)){$status='FAIL'}
    }
   }
   Record $Name $status $r
  }catch{Record $Name 'FAIL' $_.Exception.Message}
 }
 $os=Invoke-BoundedReadProvider -Timeout 45 -Block {$o=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop;$c=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15 -ErrorAction Stop;[pscustomobject]@{Caption=$o.Caption;Version=$o.Version;Build=$o.BuildNumber;Manufacturer=$c.Manufacturer;Model=$c.Model;HypervisorPresent=$c.HypervisorPresent}}
 Record 'PlatformRead' 'PASS' $os
 $files=@(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object Extension -in '.ps1','.psm1')
 $bad=@(foreach($f in $files){$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$errors);if($errors.Count){$f.FullName+': '+($errors -join ';')}})
 Record 'Syntax' $(if($bad.Count){'FAIL'}else{'PASS'}) ([pscustomobject]@{Count=$files.Count;Errors=$bad})
 Record 'Manifest' 'PASS' $integrity
 Run-Check 'ProviderFixtures' (Join-Path $PSScriptRoot 'Test-BoundedReadProvider.ps1') 'None' 180 @(0) 'TOTAL=39 PASS=39 FAIL=0'
 Run-Check 'NativeCaptureFixtures' (Join-Path $PSScriptRoot 'Test-BoundedNativeCapture.ps1') 'None' 120 @(0) 'TOTAL=44 PASS=44 FAIL=0'
 Run-Check 'SessionGuardFixtures' (Join-Path $PSScriptRoot 'Test-StandaloneDns.ps1') 'None' 120 @(0) 'TOTAL=230 PASS=230 FAIL=0'
 Run-Check 'ManifestFixtures' (Join-Path $PSScriptRoot 'Test-PackageIntegrity.ps1') 'None' 120 @(0) 'TOTAL=24 PASS=24 FAIL=0'
 Run-Check 'DeploymentFixtures' (Join-Path $PSScriptRoot 'Test-VerifiedDeployment.ps1') 'None' 180 @(0) 'TOTAL=39 PASS=39 FAIL=0'
 Run-Check 'CumulativeRunnerFixtures' (Join-Path $PSScriptRoot 'Test-CumulativeLab.ps1') 'None' 90 @(0) 'TOTAL=16 PASS=16 FAIL=0'
 $menu=Join-Path $root 'Network/NetworkRepair_ReadOnly.ps1'
 Run-Check 'Simulation' $menu 'Simulation' 90 @(0) 'Simulazioni: 7/7; nessuna modifica.'
 Run-Check 'Encoding' $menu 'EncodingTest' 90 @(0) 'Verifica visiva: nessun simbolo dovrebbe essere sostituito.'
 foreach($mode in @('Dns','Dhcp')){
  Run-Check ($mode+'ExecutionDenied') (Join-Path $root ('Integration/Invoke-Standalone'+$mode+'Lab.ps1')) 'ExecuteLab' 45 @(2) '*DEV20_EXECUTION_DISABLED*'
 }
 Import-Module (Join-Path $root 'Integration/BoundedNativeCapture.psm1') -Force
 foreach($operation in @('WINSOCK_CATALOG','WINSOCK_DUMP','TCPIP_INTERFACE_DUMP')){
  try{
   $native=Get-NetworkNativeReadEvidence -Operation $operation
   Record $operation (Get-NativeCheckStatus $operation $native) $native
  }catch{Record $operation 'FAIL' $_.Exception.Message}
 }
 # Actual diagnostic path only; 2 is a legitimate inconclusive connectivity result, not a repair failure.
 Run-Check 'LiveDiagnosis' $menu 'Diagnosis' 180 @(0,2) 'Riparazioni autorizzate: NO. Comandi di modifica: 0.'
 $badCount=@($results|Where-Object Status -eq 'FAIL').Count
 $reviewCount=@($results|Where-Object Status -eq 'REVIEW_REQUIRED').Count
 $data=[ordered]@{Scope='WINDOWS_READ_ONLY_SMOKE';NativeRepairCertified=$false;UnlockAuthorized=$false;UacCertified=$false;AclCertified=$false;CmdLauncherCertified=$false;Platform=$os;Total=$results.Count;Passed=$results.Count-$badCount-$reviewCount;Failed=$badCount;ReviewRequired=$reviewCount;Checks=@($results.ToArray())}
 $bytes=[Text.UTF8Encoding]::new($true).GetBytes((ConvertTo-Json -InputObject $data -Depth 15))
 # Write BOM explicitly, refuse overwrites.
 $stream=[IO.FileStream]::new($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$bom=[Text.UTF8Encoding]::new($true).GetPreamble();$stream.Write($bom,0,$bom.Length);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
 Write-Host ('REPORT='+$report);Write-Host ('SHA256='+(Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash)
 Write-Host ('TOTAL='+$results.Count+' PASS='+($results.Count-$badCount-$reviewCount)+' FAIL='+$badCount+' REVIEW='+$reviewCount)
 if($badCount -or $reviewCount){exit 2};exit 0
}catch{Write-Host ('BLOCKED: '+$_.Exception.Message);exit 2}
