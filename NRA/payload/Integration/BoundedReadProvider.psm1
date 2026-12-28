# Isolate read-only providers in a separate process. Never use for mutation.
Set-StrictMode -Version Latest
function Invoke-BoundedReadProvider {
 [CmdletBinding()]param([Parameter(Mandatory)][scriptblock]$Block,[object[]]$Arguments=@(),[ValidateRange(1,180)][int]$Timeout=60)
 $exe=if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'}else{Join-Path $PSHOME 'pwsh'}
 if(-not [IO.File]::Exists($exe)){throw 'READ_PROVIDER_HOST_MISSING'}
 # Script text is internal code only. Argument data is serialized separately, never interpolated as code.
 $code64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Block.ToString()))
 $args64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Management.Automation.PSSerializer]::Serialize($Arguments,12)))
 $source=@'
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue';$InformationPreference='SilentlyContinue'
try {
 $block=[scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('CODE64')))
 $data=[Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('ARGS64')))
 $values=@(& $block @data)
 if($values.Count -ne 1 -or $null -eq $values[0] -or $values[0] -is [array]){throw 'Nonunique or null result'}
 # Scalar text must not traverse Windows PowerShell extended metadata.
 $utf8=[Text.UTF8Encoding]::new($false,$true)
 if($values[0] -is [string]){$tag='NRA_READ_TEXT_V1:';$payload=$utf8.GetBytes([string]$values[0])}
 else{$tag='NRA_READ_V1:';$json=ConvertTo-Json -InputObject $values[0] -Depth 40 -Compress;$payload=$utf8.GetBytes($json)}
 $frame=[Text.Encoding]::ASCII.GetBytes($tag+[Convert]::ToBase64String($payload)+"`n")
 [Console]::Out.Flush();$stdout=[Console]::OpenStandardOutput();$stdout.Write($frame,0,$frame.Length);$stdout.Flush()
 exit 0
}catch{[Console]::Error.WriteLine('READ_PROVIDER_FAILED');exit 2}
'@
 $source=$source.Replace('CODE64',$code64).Replace('ARGS64',$args64)
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
 if($encoded.Length -gt 28000){throw 'READ_PROVIDER_REQUEST_TOO_LARGE'}
 $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
 $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
 $p=[Diagnostics.Process]::new();$p.StartInfo=$si;$started=$false
 $builders=$null
 $clock=[Diagnostics.Stopwatch]::StartNew();$budget=$Timeout*1000
 try{
  if(-not $p.Start()){throw 'READ_PROVIDER_START_FAILED'};$started=$true;$p.StandardInput.Close()
  # Bound both pipes before appending, not after reading the entire output.
  $readers=@($p.StandardOutput.BaseStream,$p.StandardError.BaseStream)
  $limits=@(12000000,65536)
  $buffers=@([byte[]]::new(8192),[byte[]]::new(8192))
  $builders=@([IO.MemoryStream]::new(),[IO.MemoryStream]::new())
  $tasks=@($null,$null);$done=@($false,$false)
  for($i=0;$i -lt 2;$i++){$tasks[$i]=$readers[$i].ReadAsync($buffers[$i],0,$buffers[$i].Length)}
  while(-not ($done[0] -and $done[1])){
   if($clock.ElapsedMilliseconds -ge $budget){throw 'READ_PROVIDER_TIMEOUT'}
   $progress=$false
   for($i=0;$i -lt 2;$i++){
    if($done[$i] -or -not $tasks[$i].IsCompleted){continue}
    $progress=$true;$n=$tasks[$i].GetAwaiter().GetResult()
    if($n -eq 0){$done[$i]=$true;continue}
    if($builders[$i].Length+$n -gt $limits[$i]){throw $(if($i -eq 0){'READ_PROVIDER_STDOUT_LIMIT'}else{'READ_PROVIDER_STDERR_LIMIT'})}
    $builders[$i].Write($buffers[$i],0,$n)
    $tasks[$i]=$readers[$i].ReadAsync($buffers[$i],0,$buffers[$i].Length)
   }
   if(-not $progress){
    # Wait for either outstanding read instead of sleeping after every pipe buffer.
    $pending=[Threading.Tasks.Task[]]@(for($i=0;$i -lt 2;$i++){if(-not $done[$i]){$tasks[$i]}})
    $remaining=[Math]::Max(0,$budget-[int]$clock.ElapsedMilliseconds)
    if($pending.Length -gt 0 -and $remaining -gt 0){[void][Threading.Tasks.Task]::WaitAny($pending,$remaining)}
   }
  }
  $left=[Math]::Max(0,$budget-[int]$clock.ElapsedMilliseconds)
  if(-not $p.WaitForExit($left)){throw 'READ_PROVIDER_TIMEOUT'}
  if($clock.ElapsedMilliseconds -ge $budget){throw 'READ_PROVIDER_TIMEOUT'}
  if($p.ExitCode -ne 0){throw ('READ_PROVIDER_FAILED_RC_'+$p.ExitCode)}
  if(-not [string]::IsNullOrWhiteSpace([Text.Encoding]::UTF8.GetString($builders[1].ToArray()))){throw 'READ_PROVIDER_STDERR'}
  $line=[Text.Encoding]::ASCII.GetString($builders[0].ToArray()).TrimEnd("`r","`n")
  if($line -cnotmatch '\A(NRA_READ_V1|NRA_READ_TEXT_V1):([A-Za-z0-9+/]*={0,2})\z'){throw 'READ_PROVIDER_INVALID_OUTPUT'}
  $tag=$Matches[1];$base64=$Matches[2]
  if($tag -ceq 'NRA_READ_V1' -and $base64.Length -eq 0){throw 'READ_PROVIDER_INVALID_OUTPUT'}
  $decoded=[Convert]::FromBase64String($base64)
  if([Convert]::ToBase64String($decoded) -cne $base64){throw 'READ_PROVIDER_INVALID_OUTPUT'}
  $raw=[Text.UTF8Encoding]::new($false,$true).GetString($decoded)
  if($tag -ceq 'NRA_READ_TEXT_V1'){return $raw}
  $parse=@{InputObject=$raw;ErrorAction='Stop'};if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$parse.DateKind='String'}
  $v=ConvertFrom-Json @parse
  if($null -eq $v -or $v -is [array]){throw 'READ_PROVIDER_INVALID_RESULT'}
  return $v
 }finally{
  if($null -ne $builders){foreach($b in $builders){$b.Dispose()}}
  # No unbounded Stop-Job/Remove-Job. Killing the worker does not prove a Windows service stopped.
  if($started){try{if(-not $p.HasExited){$p.Kill();if(-not $p.WaitForExit(2000)){throw 'READ_PROVIDER_TERMINATION_UNCONFIRMED'}}}catch{throw 'READ_PROVIDER_TERMINATION_UNCONFIRMED'}finally{$p.Dispose()}}else{$p.Dispose()}
 }
}
Export-ModuleMember -Function Invoke-BoundedReadProvider
