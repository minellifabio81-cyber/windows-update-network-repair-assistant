# Bounded byte capture, only fixed read-only native probes exported.
Set-StrictMode -Version Latest
function Invoke-BoundedNativeProcess {
 [CmdletBinding()]param([Parameter(Mandatory)][Diagnostics.ProcessStartInfo]$StartInfo,[Parameter(Mandatory)][IO.Stream]$Stdout,[Parameter(Mandatory)][IO.Stream]$Stderr,[ValidateRange(1,180)][int]$TimeoutSeconds=90,[ValidateRange(1,16777216)][int]$MaxBytes=16777216,[scriptblock]$Inspect)
 if($StartInfo.UseShellExecute -or -not $StartInfo.RedirectStandardOutput -or -not $StartInfo.RedirectStandardError -or -not $StartInfo.RedirectStandardInput){throw 'NATIVE_CAPTURE_INVALID_START_INFO'}
 if(-not $Stdout.CanWrite -or -not $Stderr.CanWrite -or [object]::ReferenceEquals($Stdout,$Stderr)){throw 'NATIVE_CAPTURE_INVALID_SINK'}
 $p=[Diagnostics.Process]::new();$p.StartInfo=$StartInfo;$started=$false
 $clock=[Diagnostics.Stopwatch]::StartNew();$budget=$TimeoutSeconds*1000
 try{
  if(-not $p.Start()){throw 'NATIVE_CAPTURE_START_FAILED'};$started=$true
  $p.StandardInput.Close()
  $readers=@($p.StandardOutput.BaseStream,$p.StandardError.BaseStream)
  $sinks=@($Stdout,$Stderr);$buffers=@([byte[]]::new(8192),[byte[]]::new(8192))
  $tasks=@($null,$null);$done=@($false,$false);$counts=@([long]0,[long]0)
  for($i=0;$i -lt 2;$i++){$tasks[$i]=$readers[$i].ReadAsync($buffers[$i],0,$buffers[$i].Length)}
  while(-not ($done[0] -and $done[1])){
   if($clock.ElapsedMilliseconds -ge $budget){throw 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN'}
   if($null -ne $Inspect){& $Inspect | Out-Null}
   $progress=$false
   for($i=0;$i -lt 2;$i++){
    if($done[$i] -or -not $tasks[$i].IsCompleted){continue}
    $progress=$true;$n=$tasks[$i].GetAwaiter().GetResult()
    if($n -eq 0){$done[$i]=$true;continue}
    if($counts[$i]+$n -gt $MaxBytes){throw $(if($i -eq 0){'NATIVE_CAPTURE_STDOUT_LIMIT_RESULT_UNCERTAIN'}else{'NATIVE_CAPTURE_STDERR_LIMIT_RESULT_UNCERTAIN'})}
    $sinks[$i].Write($buffers[$i],0,$n);$counts[$i]+=$n
    $tasks[$i]=$readers[$i].ReadAsync($buffers[$i],0,$buffers[$i].Length)
   }
   if(-not $progress){
    $pending=[Threading.Tasks.Task[]]@(for($i=0;$i -lt 2;$i++){if(-not $done[$i]){$tasks[$i]}})
    $remaining=[Math]::Max(0,$budget-[int]$clock.ElapsedMilliseconds)
    if($null -ne $Inspect){$remaining=[Math]::Min(20,$remaining)}
    if($pending.Length -gt 0 -and $remaining -gt 0){[void][Threading.Tasks.Task]::WaitAny($pending,$remaining)}
   }
  }
  # A child can close both pipes before exiting; maintain the time limit and inspection.
  while(-not $p.HasExited){
   if($clock.ElapsedMilliseconds -ge $budget){throw 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN'}
   if($null -ne $Inspect){& $Inspect | Out-Null}
   [void]$p.WaitForExit(20)
  }
  if($clock.ElapsedMilliseconds -ge $budget){throw 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN'}
  if($null -ne $Inspect){& $Inspect | Out-Null}
  $Stdout.Flush();$Stderr.Flush()
  [pscustomobject]@{ExitCode=$p.ExitCode;StdoutBytes=$counts[0];StderrBytes=$counts[1]}
 }finally{
  if($started){try{
   if(-not $p.HasExited){$p.Kill();if(-not $p.WaitForExit(3000)){throw 'Process exit not observed'}}
  }catch{throw 'NATIVE_CAPTURE_TERMINATION_UNCONFIRMED'}finally{$p.Dispose()}}else{$p.Dispose()}
 }
}
# Check for non-whitespace content, not semantic validity of localized netsh output.
function Test-NativeEvidenceContent([byte[]]$Bytes){
 if($null -eq $Bytes -or $Bytes.Length -eq 0){return $false}
 $offset=0
 if($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191){$offset=3}
 elseif($Bytes.Length -ge 2 -and (($Bytes[0] -eq 255 -and $Bytes[1] -eq 254) -or ($Bytes[0] -eq 254 -and $Bytes[1] -eq 255))){$offset=2}
 for($i=$offset;$i -lt $Bytes.Length;$i++){if($Bytes[$i] -notin @(0,9,10,11,12,13,32)){return $true}}
 return $false
}
# Classify transport separately from content. No observation is a certified backup.
function Get-NativeReadClassification([string]$Operation,[int]$ExitCode,[long]$StderrBytes,[bool]$ContentPresent){
 if($ExitCode -ne 0 -or $StderrBytes -ne 0){return 'NATIVE_READ_ERROR'}
 if($ContentPresent){return 'OBSERVED_READ_ONLY'}
 if($Operation -ceq 'WINSOCK_DUMP'){return 'NATIVE_EMPTY_DUMP'}
 return 'REVIEW_REQUIRED'
}
# Private transport classification for a fixed repair worker. A process report is
# never proof of a repair, rollback, or permission to retry; timeout is uncertain.
function Get-NativeMutationTransportReview($Capture,[byte[]]$Stdout,[byte[]]$Stderr,[string]$Failure){
 $r=[ordered]@{Status='RESULT_UNCERTAIN';Reason='CAPTURE_INCOMPLETE';ExitCode=$null;StdoutBytes=$Stdout.Length;StderrBytes=$Stderr.Length;RepairCertified=$false;RetryAuthorized=$false;UnlockAuthorized=$false}
 if(-not [string]::IsNullOrEmpty($Failure)){$r.Reason=$Failure;return [pscustomobject]$r}
 if($null -eq $Capture -or $Capture -is [array]){return [pscustomobject]$r}
 foreach($name in @('ExitCode','StdoutBytes','StderrBytes')){if($null -eq $Capture.PSObject.Properties[$name]){return [pscustomobject]$r}}
 if($Capture.ExitCode -isnot [int] -or $Capture.StdoutBytes -isnot [long] -or $Capture.StderrBytes -isnot [long] -or $Capture.StdoutBytes -ne $Stdout.Length -or $Capture.StderrBytes -ne $Stderr.Length){return [pscustomobject]$r}
 $r.ExitCode=$Capture.ExitCode
 if($Capture.ExitCode -ne 0){$r.Reason='NONZERO_EXIT';return [pscustomobject]$r}
 if($Stderr.Length -ne 0){$r.Reason='STDERR_PRESENT';return [pscustomobject]$r}
 $marker=[Text.Encoding]::ASCII.GetBytes('NRA_DNS_COMMAND_REPORTED')
 if($Stdout.Length -ne $marker.Length){$r.Reason='INVALID_MARKER';return [pscustomobject]$r}
 for($i=0;$i -lt $marker.Length;$i++){if($Stdout[$i] -ne $marker[$i]){$r.Reason='INVALID_MARKER';return [pscustomobject]$r}}
 $r.Status='COMMAND_REPORTED_REVIEW';$r.Reason='EXACT_WORKER_MARKER'
 [pscustomobject]$r
}
function Get-NetworkNativeReadEvidence {
 [CmdletBinding()]param([Parameter(Mandatory)][ValidateSet('WINSOCK_CATALOG','WINSOCK_DUMP','TCPIP_INTERFACE_DUMP')][string]$Operation)
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'WINDOWS_51_X64_REQUIRED'}
 $system=[Environment]::GetFolderPath('System');$exe=Join-Path $system 'netsh.exe'
 $attrs=[IO.File]::GetAttributes($exe);if($attrs -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'INVALID_NETSH_BINARY'}
 $arguments=switch -CaseSensitive ($Operation.ToUpperInvariant()){'WINSOCK_CATALOG'{'winsock show catalog'} 'WINSOCK_DUMP'{'winsock dump'} 'TCPIP_INTERFACE_DUMP'{'interface dump'} default{throw 'Unsupported read operation'}}
 $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments=$arguments;$si.WorkingDirectory=$system;$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
 $o=[IO.MemoryStream]::new();$e=[IO.MemoryStream]::new();$sha=[Security.Cryptography.SHA256]::Create()
 try{
  $r=Invoke-BoundedNativeProcess -StartInfo $si -Stdout $o -Stderr $e -TimeoutSeconds 45
  $oh=[BitConverter]::ToString($sha.ComputeHash($o.ToArray())).Replace('-','').ToLowerInvariant();$eh=[BitConverter]::ToString($sha.ComputeHash($e.ToArray())).Replace('-','').ToLowerInvariant()
  $contentPresent=Test-NativeEvidenceContent $o.ToArray()
  [pscustomobject]@{Operation=$Operation;Status=(Get-NativeReadClassification $Operation $r.ExitCode $r.StderrBytes $contentPresent);ContentPresent=$contentPresent;BackupCertified=$false;ExitCode=$r.ExitCode;StdoutBytes=$r.StdoutBytes;StderrBytes=$r.StderrBytes;StdoutSha256=$oh;StderrSha256=$eh;RepairCertified=$false;UnlockAuthorized=$false;RetryAuthorized=$false}
 }finally{$sha.Dispose();$o.Dispose();$e.Dispose()}
}
Export-ModuleMember -Function Get-NetworkNativeReadEvidence
