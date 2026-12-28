param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop'
$ProgressPreference = 'SilentlyContinue'
if($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5){throw 'Use Windows PowerShell 5.1 in the test VM.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run without elevation.'}
$source=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path,[Text.Encoding]::ASCII)
$marker="`r`n:WURA_PS_PAYLOAD`r`n"
$pos=$source.IndexOf($marker)
if($pos -lt 0){throw 'Payload not found'}
$body=$source.Substring(0,$pos);$payload=$source.Substring($pos+$marker.Length)
$cmds=[regex]::Matches($body,'(?m)-Command "([^"\r\n]*)"(?:[ >\r]|$)')
$tested=0
$syntaxFailures=0
foreach($m in $cmds){
    $tokens=$null;$errors=$null
    [void][System.Management.Automation.Language.Parser]::ParseInput($m.Groups[1].Value,[ref]$tokens,[ref]$errors)
    if($errors.Count){
        $line=1+[regex]::Matches($body.Substring(0,$m.Index),'\n').Count
        foreach($err in $errors){Write-Output ('SYNTAX_FAIL BAT line='+$line+' offset='+$err.Extent.StartOffset+' '+$err.Message);$syntaxFailures++}
    };$tested++
}
if($syntaxFailures -gt 0){throw ('Embedded command syntax errors: '+$syntaxFailures)}
$tokens=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($payload,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Self-test payload syntax: '+$errors[0].Message)}
$wm=[regex]::Match($source,'(?ms)^:WURA_WORKSPACE_PAYLOAD\r\n(.*?)(?=^:WURA_PS_PAYLOAD\r\n)')
if(-not $wm.Success){throw 'Workspace payload absent'}
$tokens=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($wm.Groups[1].Value,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Workspace payload syntax: '+$errors[0].Message)}
$rsec=[regex]::Match($body,'(?ms)^:EnsureRestoreHelper\r\n.*?(?=^:EnsureRestoreHelper_FAILED\r\n)')
$renc=([regex]::Matches($rsec.Value,'(?m)^    echo ([A-Za-z0-9+/=]+)\r?$')|ForEach-Object{$_.Groups[1].Value}) -join ''
if(-not $renc){throw 'Restore helper payload absent'}
$rhelper=[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($renc))
$tokens=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($rhelper,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('Restore helper syntax: '+$errors[0].Message)}
Write-Output "PASS syntax $tested inline PowerShell commands, workspace, restore helper and self-test payload"
$sec=[regex]::Match($body,'(?ms)^:RunSfcPass\r\n.*?(?=^:\w+\r\n)')
$matches=@([regex]::Matches($sec.Value,'(?m)-Command "([^"\r\n]*)"(?:[ >\r]|$)')|Where-Object{$_.Groups[1].Value.Contains('CBS_UNAVAILABLE')})
if($matches.Count -ne 1){throw 'Classifier not uniquely found'}
$code=$matches[0].Groups[1].Value
if(([regex]::Matches($code,'\$env:SystemRoot')).Count -ne 1){throw 'Unexpected classifier path references'}
# Only replace source root to ensure no actual CBS access; classifier logic stays unchanged.
$code=$code.Replace('$env:SystemRoot','$env:WURA_FIXTURE_ROOT')
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(('$ProgressPreference = ''SilentlyContinue'';'+"`n"+$code)))
$exe=Join-Path $PSHOME 'powershell.exe'
$work=Join-Path ([IO.Path]::GetTempPath()) ('WURA_RC15_SFC_'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$parent=Get-Item -LiteralPath $work
while($null -ne $parent){if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse path in fixture'};$parent=$parent.Parent}
$repair=@([IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'fixture_sfc_repaired.txt')))
$clean=@([IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'fixture_sfc_clean.txt')))
if($repair.Count -ne 490 -or $clean.Count -ne 483){throw 'Fixture count mismatch'}
$script:passed=0
function Case([string]$name,[string[]]$rows,[int]$rc,[string]$want,[bool]$rotate=$false){
    $case=Join-Path $work $name
    $win=Join-Path $case 'FakeWindows';$logs=Join-Path $win 'Logs\CBS'
    [void][IO.Directory]::CreateDirectory($logs)
    $cbs=Join-Path $logs 'CBS.log'
    $historical="2026-01-01 09:00:00 [SR] Repaired file from older session`r`n"
    [IO.File]::WriteAllText($cbs,$historical,[Text.UTF8Encoding]::new($false))
    $offset=(Get-Item -LiteralPath $cbs).Length
    $id=(Get-Item -LiteralPath $cbs).CreationTimeUtc.Ticks
    [IO.File]::AppendAllText($cbs,($rows -join "`r`n")+"`r`n",[Text.UTF8Encoding]::new($false))
    if($rotate){$id=$id-1}
    $si=[Diagnostics.ProcessStartInfo]::new()
    $si.FileName=$exe;$si.Arguments='-NoProfile -NonInteractive -EncodedCommand '+$encoded;$si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    $vars=@{WURA_FIXTURE_ROOT=$win;SFC_CBS_START_BYTES=[string]$offset;SFC_CBS_START_ID=[string]$id;SFC_CBS_START_TIME='2026-01-01 09:00:00';SFC_RC=[string]$rc;SFC_CLASSFILE=(Join-Path $case 'result.txt');SFC_DETAILFILE=(Join-Path $case 'sr.txt')}
    foreach($k in $vars.Keys){$si.EnvironmentVariables[$k]=$vars[$k]}
    $proc=[Diagnostics.Process]::new();$proc.StartInfo=$si
    try{if(-not $proc.Start()){throw 'Child failed to start'};$ot=$proc.StandardOutput.ReadToEndAsync();$et=$proc.StandardError.ReadToEndAsync();if(-not $proc.WaitForExit(30000)){$proc.Kill();throw 'Fixture child timed out'};$proc.WaitForExit();$err=$et.GetAwaiter().GetResult();if($proc.ExitCode -ne 0 -or $err.Trim().Length -ne 0){throw ('Classifier RC='+$proc.ExitCode+' '+$err+' '+$ot.GetAwaiter().GetResult())}}finally{$proc.Dispose()}
    $fields=@{};foreach($line in [IO.File]::ReadAllLines($vars.SFC_CLASSFILE)){if($line -notmatch '^([A-Z_]+)=(.*)$' -or $fields.ContainsKey($Matches[1])){throw 'Invalid result protocol'};$fields.Add($Matches[1],$Matches[2])}
    if($fields.Count -ne 5 -or $fields.STATUS -cne $want){throw "FAIL $name expected=$want actual=$($fields.STATUS)"}
    $script:passed++;Write-Output "PASS $name expected=$want"
}
Case 'synthetic_repaired' $repair 0 'REPAIRED'
Case 'synthetic_clean' $clean 0 'CLEAN'
Case 'no_terminal' @($repair[0..($repair.Count-2)]) 0 'UNKNOWN'
Case 'no_commit' @($repair|Where-Object{$_ -notlike '*Committing transaction*'}) 0 'UNKNOWN'
Case 'no_repair_complete' @($repair|Where-Object{$_ -notmatch '\[SR\] Repair complete$'}) 0 'UNKNOWN'
Case 'missing_path' (@('[SR] Repairing file C:\other from store')+$repair) 0 'UNKNOWN'
Case 'unrepaired_precedence' ($repair+@('[SR] Cannot repair member file')) 0 'UNREPAIRED'
Case 'nonzero_rc' $repair 5 'FAILED'
Case 'rotation' $repair 0 'UNKNOWN' $true
Case 'success_marker_alone' @($repair[-1]) 0 'UNKNOWN'
Case 'out_of_order' (@($repair[0..($repair.Count-3)])+@($repair[-1],$repair[-2])) 0 'UNKNOWN'
Case 'history_only' @() 0 'UNKNOWN'
Case 'legacy_explicit' @('[SR] Repaired file from backup') 0 'REPAIRED'
Case 'multiple_groups' ($repair+$repair) 0 'UNKNOWN'
Case 'attempt_only' @('[SR] Repairing 3 components','[SR] Verify complete') 0 'UNKNOWN'
Write-Output "TOTAL=$script:passed PASS=$script:passed FAIL=0"
Write-Output "Fixture outputs: $work"
