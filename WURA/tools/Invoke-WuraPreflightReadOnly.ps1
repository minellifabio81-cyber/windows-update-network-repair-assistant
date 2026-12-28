# Verify the candidate and execute only --preflight-only. No elevation.
[CmdletBinding()]param()
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required; no UAC'}
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$root=Split-Path $PSScriptRoot -Parent;$bat=Join-Path $root 'payload\WURA_Standalone_RC15.bat'
if($bat -cnotmatch '^[A-Za-z]:\\[^:]*$' -or $bat -match '[\x00-\x1f\x25\x21&|<>^\x22()]'){throw 'Use a simple local folder such as C:\WURA-Lab\dev6'}
$expected='45ee07596517314e41e382da8d7306db453606ce82ab095fa3b07a9e9ae0cc51'
$hash=(Get-FileHash -LiteralPath $bat -Algorithm SHA256).Hash.ToLowerInvariant();if($hash -cne $expected){throw 'Unexpected BAT hash'}
$bridge=Join-Path $PSScriptRoot 'Wura-CmdBridge.cmd';$bridgeExpected='fc6034cb9dfe9a9542fbc34284cef0c16c8d8a85990aa617caae0ffc71da8608';if((Get-FileHash -LiteralPath $bridge -Algorithm SHA256).Hash.ToLowerInvariant() -cne $bridgeExpected){throw 'Unexpected CMD bridge hash'}
$system=[Environment]::GetFolderPath('System');$exe=Join-Path $system 'cmd.exe';$q=[char]34
$si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='/d /v:off /s /c '+$q+$q+$bridge+$q+' --preflight-only'+$q;$si.WorkingDirectory=$system;$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
$p=[Diagnostics.Process]::new();$p.StartInfo=$si;$rc=-1;$stdout='';$stderr='';$verdict='READ_ONLY_PREFLIGHT_UNVERIFIED'
try{
 if(!$p.Start()){throw 'Cannot start preflight'};$p.StandardInput.Close();$ot=$p.StandardOutput.ReadToEndAsync();$et=$p.StandardError.ReadToEndAsync()
 if(!$p.WaitForExit(60000)){if(!$p.HasExited){$p.Kill();[void]$p.WaitForExit(3000)};throw 'Preflight timed out'}
 $p.WaitForExit();$rc=$p.ExitCode;$stdout=$ot.GetAwaiter().GetResult();$stderr=$et.GetAwaiter().GetResult()
 if((Get-FileHash -LiteralPath $bat -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected -or (Get-FileHash -LiteralPath $bridge -Algorithm SHA256).Hash.ToLowerInvariant() -cne $bridgeExpected){throw 'BAT or CMD bridge changed'}
 if($rc -eq 0 -and $stdout.Contains('READ_ONLY_PREFLIGHT_PASS') -and !$stderr.Trim()){$verdict='READ_ONLY_PREFLIGHT_PASS'}
}catch{$stderr=$stderr+"`r`n"+$_.Exception.Message}finally{$p.Dispose()}
# Use one expression per element: unparenthesized '+' with commas can flatten the array.
$utc=[datetime]::UtcNow.ToString('o')
$lines=[string[]]@(
    ('UTC='+$utc)
    'SCOPE=NON_ELEVATED_PREFLIGHT_ONLY; NO_REPAIR_CERTIFICATION'
    ('BAT_SHA256='+$hash)
    ('EXIT_CODE='+$rc)
    ('VERDICT='+$verdict)
    '=== STDOUT ==='
    $stdout
    '=== STDERR ==='
    $stderr
)
# The report is written in the repository root, not in the protected payload.
$file=Join-Path $root ('WURA_dev6_Preflight_'+[guid]::NewGuid().ToString('N')+'.txt');$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`r`n")+"`r`n")
$fs=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$fs.Write($bytes,0,$bytes.Length);$fs.Flush($true)}finally{$fs.Dispose()}
Write-Host $stdout;Write-Host $verdict;Write-Host ('Report: '+$file);if($verdict -cne 'READ_ONLY_PREFLIGHT_PASS'){exit 2};exit 0
