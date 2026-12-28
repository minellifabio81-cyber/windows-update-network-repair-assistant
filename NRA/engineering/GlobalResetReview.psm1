# Review-only policy for standalone global-reset candidates. No native command, no unlock.
Set-StrictMode -Version Latest
# Experimental VM scope only. Profile is evidence, never authority or a backup for replay.
function Assert-TcpipTrialProfile($Profile,[datetime]$Now) {
    if($Profile.Schema -cne 'network-configuration-evidence/1' -or $Profile.RepairAuthorized -isnot [bool] -or $Profile.RepairAuthorized -or $Profile.Restorable -isnot [bool] -or $Profile.Restorable -or ($Profile.MutationCommands -isnot [int] -and $Profile.MutationCommands -isnot [long]) -or $Profile.MutationCommands -ne 0){throw 'Invalid evidence scope'}
    if($Profile.RegistryCaptured -isnot [bool] -or -not $Profile.RegistryCaptured -or $Profile.WmiCaptured -isnot [bool] -or -not $Profile.WmiCaptured -or $Profile.PersistentRoutesCaptured -isnot [bool] -or -not $Profile.PersistentRoutesCaptured -or $Profile.DnsPolicyObserved -isnot [bool] -or $Profile.DnsPolicyObserved){throw 'Incomplete profile or DNS policy'}
    if($Profile.MachineBinding -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Invalid machine binding'}
    $start=[DateTimeOffset]::Parse([string]$Profile.StartedUTC).UtcDateTime;$end=[DateTimeOffset]::Parse([string]$Profile.FinishedUTC).UtcDateTime;$boot=[DateTimeOffset]::Parse([string]$Profile.BootUTC).UtcDateTime
    if($Now.Kind -ne 'Utc' -or $boot -gt $start -or $start -gt $end -or $end -gt $Now -or ($Now-$end).TotalSeconds -gt 60 -or ($end-$start).TotalSeconds -gt 120){throw 'Profile stale or invalid'}
    $is=[DateTimeOffset]::Parse([string]$Profile.Inventory.StartedUTC).UtcDateTime;$ie=[DateTimeOffset]::Parse([string]$Profile.Inventory.FinishedUTC).UtcDateTime
    if($is -lt $start -or $ie -lt $is -or $ie -gt $end){throw 'Inventory timestamp mismatch'}
    $top=Get-NetworkTopology $Profile.Inventory
    if($top.Status -cne 'CANDIDATE' -or $top.Mode -cne 'DHCP' -or $top.IPv4 -cne 'VALID' -or ([guid]$Profile.TargetGuid).ToString() -cne $top.InterfaceGuid){throw 'Single healthy DHCP path required for laboratory reset'}
    $idx=$top.InterfaceIndex
    $c=@($Profile.WmiConfigurations);if($c.Count -ne 1 -or $c[0].IPEnabled -isnot [bool] -or -not $c[0].IPEnabled -or $c[0].DHCPEnabled -isnot [bool] -or -not $c[0].DHCPEnabled -or $c[0].InterfaceIndex -ne $idx -or ([guid]$c[0].SettingID).ToString() -cne $top.InterfaceGuid){throw 'WMI DHCP identity not unique'}
    if(@($c[0].DefaultIPGateway).Count -ne 1 -or $c[0].DefaultIPGateway[0] -cne $top.Gateway -or $c[0].DHCPServer -in @($null,'','0.0.0.0','255.255.255.255')){throw 'DHCP gateway or server unavailable'}
    $v4=@();foreach($value in $c[0].IPAddress){$ip=[Net.IPAddress]::Parse($value);if($ip.AddressFamily -eq 'InterNetwork'){$v4+=@($ip.ToString())}elseif(-not $ip.IsIPv6LinkLocal){throw 'Non-link-local IPv6 outside lab scope'}}
    if($v4.Count -ne 1 -or $v4[0] -cne $top.SourceIPv4){throw 'WMI IPv4 differs'}
    if(@($Profile.PersistentRoutes).Count -ne 0){throw 'Persistent routes present'}
    $sections=$Profile.Inventory.Sections
    $interfaces=@(($sections|Where-Object Name -ceq 'IPv4Interfaces').Rows|Where-Object InterfaceIndex -ne 1)
    if($interfaces.Count -ne 1 -or $interfaces[0].InterfaceIndex -ne $idx -or $interfaces[0].AutomaticMetric -ne 1){throw 'Multiple IPv4 interfaces or manual metric'}
    $addresses=@(($sections|Where-Object Name -ceq 'IPv4Addresses').Rows|Where-Object InterfaceIndex -ne 1)
    if($addresses.Count -ne 1 -or $addresses[0].InterfaceIndex -ne $idx -or $addresses[0].PrefixOrigin -ne 3 -or $addresses[0].SuffixOrigin -ne 3){throw 'IPv4 not DHCP-derived'}
    if(@(($sections|Where-Object Name -ceq 'IPv6DefaultRoutes').Rows).Count -ne 0){throw 'IPv6 default route present'}
    foreach($r in ($sections|Where-Object Name -ceq 'IPv4Routes').Rows){if($r.InterfaceIndex -notin @(1,$idx) -or $r.Protocol -notin @(2,3)){throw 'Nonstandard active route'}}
    $fields=@($Profile.RegistryFields)
    foreach($name in @('EnableDHCP','NameServer','Domain','SearchList','IPAddress','SubnetMask','DefaultGateway','DhcpNameServer')){
        $f=@($fields|Where-Object Name -ceq $name);if($f.Count -ne 1 -or $f[0].Present -isnot [bool]){throw 'Registry field absent or ambiguous'};$f=$f[0]
        if(-not $f.Present -and ($f.Kind -cne 'ABSENT' -or $null -ne $f.Value)){throw 'Invalid absent registry field'}
        if($name -ceq 'EnableDHCP'){if(-not $f.Present -or $f.Kind -cne 'DWord' -or ($f.Value -isnot [int] -and $f.Value -isnot [long]) -or $f.Value -ne 1){throw 'Persistent DHCP not verified'}}
        elseif($name -ceq 'DhcpNameServer'){if(-not $f.Present -or $f.Kind -cne 'String' -or $f.Value -isnot [string]){throw 'DHCP DNS not verified'};$dns=@($f.Value -split '[,\s]+'|Where-Object {$_});if(-not $dns.Count -or ($dns -join '|') -cne (@($top.Dns) -join '|') -or ($dns -join '|') -cne (@($c[0].DNSServerSearchOrder) -join '|')){throw 'DNS differs from DHCP'}}
        elseif($f.Present){if($name -cin @('NameServer','Domain','SearchList')){if($f.Kind -cne 'String' -or $f.Value -cne ''){throw ('Manual setting: '+$name)}}else{if($f.Kind -cne 'MultiString' -or $f.Value -isnot [array] -or @($f.Value|Where-Object {$_ -cnotin @('','0.0.0.0')}).Count){throw ('Manual setting: '+$name)}}}
    }
    return $top.InterfaceGuid
}

function New-ResetReview([string]$Status,[string]$Reason){
 [pscustomobject]@{Status=$Status;Reason=$Reason;RepairAuthorized=$false;RepairCertified=$false;RetryAuthorized=$false;UnlockAuthorized=$false;Restorable=$false;MutationCommands=0}
}
# Text is a diagnostic hint only. Preserve raw-byte hashes and never infer a failed registry key.
function Get-ResetTextHint([byte[]]$Bytes){
 if($Bytes.Length -eq 0){return [pscustomobject]@{Encoding='EMPTY';AccessDenied='NOT_OBSERVED';TextDecoded=$true}}
 $encoding='UTF8_OR_ASCII';$offset=0
 try{
  if($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191){$offset=3;$encoding='UTF8_BOM';$decoder=[Text.UTF8Encoding]::new($false,$true)}
  elseif($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254){$offset=2;$encoding='UTF16LE_BOM';$decoder=[Text.UnicodeEncoding]::new($false,$true,$true)}
  elseif($Bytes.Length -ge 2 -and $Bytes[0] -eq 254 -and $Bytes[1] -eq 255){$offset=2;$encoding='UTF16BE_BOM';$decoder=[Text.UnicodeEncoding]::new($true,$true,$true)}
  else{$decoder=[Text.UTF8Encoding]::new($false,$true)}
  $text=$decoder.GetString($Bytes,$offset,$Bytes.Length-$offset)
  if($text.Contains([char]0)){throw 'Embedded NUL or unmarked encoding'}
  $hint=if($text -match '(?im)^[ \t]*(?:Access(?: is)? denied|Accesso negato)\.?[ \t]*\r?$'){'OBSERVED_EXACT_LINE'}else{'NOT_OBSERVED_IN_DECODED_TEXT'}
  return [pscustomobject]@{Encoding=$encoding;AccessDenied=$hint;TextDecoded=$true}
 }catch{
  # OEM/ANSI may be unknown. An exact ASCII line is still an observation, not an interpretation of all bytes.
  $text=[Text.Encoding]::GetEncoding(28591).GetString($Bytes)
  $hint=if($text -match '(?im)^[ \t]*(?:Access(?: is)? denied|Accesso negato)\.?[ \t]*\r?$'){'OBSERVED_ASCII_LINE_UNKNOWN_ENCODING'}else{'UNKNOWN_ENCODING'}
  return [pscustomobject]@{Encoding='UNVERIFIED';AccessDenied=$hint;TextDecoded=$false}
 }
}
function Get-ResetByteDigest([byte[]]$Bytes){$h=[Security.Cryptography.SHA256]::Create();try{[BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function New-ResetCaptureResult([string]$Status,[string]$Reason,$Details=$null){
 $r=New-ResetReview $Status $Reason
 $r|Add-Member -NotePropertyName CaptureVerified -NotePropertyValue ($null -ne $Details)
 $r|Add-Member -NotePropertyName CaptureDetails -NotePropertyValue $Details
 return $r
}
function Get-ResetCaptureReview {
 [CmdletBinding()]param([Parameter(Mandatory)][ValidateSet('WINSOCK','TCPIP')][string]$Mode,$Capture,[byte[]]$Stdout=@(),[byte[]]$Stderr=@(),[byte[]]$ResetLog=@(),[string]$Failure='')
 if($Failure){return (New-ResetCaptureResult 'RESULT_UNCERTAIN' $Failure)}
 try{
  if($null -eq $Capture -or $Capture -is [array] -or $Capture.ExitCode -isnot [int] -or $Capture.StdoutBytes -isnot [long] -or $Capture.StderrBytes -isnot [long] -or $Capture.StdoutBytes -ne $Stdout.Length -or $Capture.StderrBytes -ne $Stderr.Length -or $Stdout.Length -gt 16777216 -or $Stderr.Length -gt 16777216 -or $ResetLog.Length -gt 16777216){throw 'Capture incomplete or invalid'}
  if($Mode -ceq 'WINSOCK' -and $ResetLog.Length){throw 'Unexpected TCP/IP log'}
  $outHint=Get-ResetTextHint $Stdout;$errHint=Get-ResetTextHint $Stderr;$logHint=Get-ResetTextHint $ResetLog
  $denied=@($outHint,$errHint,$logHint | Where-Object {$_.AccessDenied -like 'OBSERVED*'}).Count -gt 0
  $logState=if($Mode -ceq 'WINSOCK'){'NOT_APPLICABLE'}elseif(!$ResetLog.Length){'EMPTY'}elseif(-not (Test-ResetEvidenceBytes $ResetLog)){'NO_SUBSTANTIVE_BYTES'}else{'PRESENT_UNVERIFIED_CONTENT'}
  $d=[pscustomobject]@{NativeExitCode=$Capture.ExitCode;StdoutBytes=$Stdout.Length;StderrBytes=$Stderr.Length;ResetLogBytes=$ResetLog.Length;StdoutSHA256=(Get-ResetByteDigest $Stdout);StderrSHA256=(Get-ResetByteDigest $Stderr);ResetLogSHA256=(Get-ResetByteDigest $ResetLog);ResetLogState=$logState;StdoutHint=$outHint;StderrHint=$errHint;ResetLogHint=$logHint;AccessDeniedMessageObserved=$denied;FailureTarget='NOT_IDENTIFIED';EvidenceAuthority='CAPTURE_CONSISTENCY_ONLY'}
  if($Capture.ExitCode -ne 0){return (New-ResetCaptureResult 'NATIVE_NONZERO_REVIEW' ('Native exit code '+$Capture.ExitCode+'; reset log '+$logState+'; access-denied hint='+$denied+'; no target inferred') $d)}
  if($Stderr.Length){return (New-ResetCaptureResult 'NATIVE_OUTPUT_UNCERTAIN_REVIEW' 'Stderr present' $d)}
  if($denied){return (New-ResetCaptureResult 'NATIVE_OUTPUT_UNCERTAIN_REVIEW' 'Access-denied text observed despite zero exit code; no target inferred' $d)}
  if(-not (Test-ResetEvidenceBytes $Stdout)){return (New-ResetCaptureResult 'NATIVE_OUTPUT_UNCERTAIN_REVIEW' 'No substantive stdout' $d)}
  if($Mode -ceq 'TCPIP' -and -not (Test-ResetEvidenceBytes $ResetLog)){return (New-ResetCaptureResult 'NATIVE_OUTPUT_UNCERTAIN_REVIEW' 'TCP/IP reset log empty or whitespace' $d)}
  return (New-ResetCaptureResult 'COMMAND_REPORTED_PENDING_REBOOT_REVIEW' 'Native command reported only; localized output and partial effects require independent review' $d)
 }catch{return (New-ResetCaptureResult 'RESULT_UNCERTAIN' $_.Exception.Message)}
}
function Test-ResetEvidenceBytes([byte[]]$Bytes){
 $offset=0
 if($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191){$offset=3}
 elseif($Bytes.Length -ge 2 -and (($Bytes[0] -eq 255 -and $Bytes[1] -eq 254) -or ($Bytes[0] -eq 254 -and $Bytes[1] -eq 255))){$offset=2}
 for($i=$offset;$i -lt $Bytes.Length;$i++){if($Bytes[$i] -notin @(0,9,10,11,12,13,32)){return $true}};return $false
}
function Get-ResetPreflightReview {
 [CmdletBinding()]param([Parameter(Mandatory)][ValidateSet('WINSOCK','TCPIP')][string]$Mode,$Profile,$Dns,$ReadEvidence,$SessionInventory,[datetime]$Now=[datetime]::UtcNow)
 try{
  if($null -eq $SessionInventory -or $SessionInventory.Complete -isnot [bool] -or -not $SessionInventory.Complete -or $null -eq $SessionInventory.PSObject.Properties['Outstanding']){throw 'Session inventory incomplete'}
  if(@($SessionInventory.Outstanding).Count){throw 'Outstanding session: preserve evidence and review snapshot; do not dispatch'}
  [void](Assert-TcpipTrialProfile $Profile $Now)
  if($Dns.Assessment.Status -cne 'HEALTHY_OBSERVED' -or $Dns.Assessment.RepairAuthorized -isnot [bool] -or $Dns.Assessment.RepairAuthorized -or $Dns.Assessment.MutationCommands -ne 0){throw 'Healthy baseline not established'}
  $start=[datetimeoffset]::Parse([string]$Dns.StartedUTC).UtcDateTime;$end=[datetimeoffset]::Parse([string]$Dns.FinishedUTC).UtcDateTime
  if($start -gt $end -or $end -gt [datetimeoffset]::Parse([string]$Profile.StartedUTC).UtcDateTime -or $end -gt $Now -or ($Now-$end).TotalSeconds -gt 120 -or ($end-$start).TotalSeconds -gt 120){throw 'DNS observation stale or invalid'}
  if((Get-StandaloneDnsAssessment (Get-NetworkTopology $Profile.Inventory) @($Dns.Tcp) @($Dns.Dns)).Status -cne 'HEALTHY_OBSERVED'){throw 'DNS/TCP evidence not correlated with profile'}
  $expected=@(if($Mode -ceq 'WINSOCK'){'WINSOCK_CATALOG';'WINSOCK_DUMP'}else{'TCPIP_INTERFACE_DUMP'})
  if(@($ReadEvidence).Count -ne $expected.Count){throw 'Missing or unexpected native evidence'}
  foreach($op in $expected){
   $e=@($ReadEvidence|Where-Object Operation -ceq $op);if($e.Count -ne 1){throw 'Native evidence identity mismatch'};$e=$e[0]
   if($e.BackupCertified -isnot [bool] -or $e.BackupCertified -or $e.RepairCertified -isnot [bool] -or $e.RepairCertified -or $e.UnlockAuthorized -isnot [bool] -or $e.UnlockAuthorized -or $e.RetryAuthorized -isnot [bool] -or $e.RetryAuthorized -or ($e.ExitCode -isnot [int] -and $e.ExitCode -isnot [long]) -or $e.ExitCode -ne 0 -or ($e.StderrBytes -isnot [int] -and $e.StderrBytes -isnot [long]) -or $e.StderrBytes -ne 0 -or ($e.StdoutBytes -isnot [int] -and $e.StdoutBytes -isnot [long]) -or $e.StdoutBytes -lt 0 -or $e.StdoutBytes -gt 16777216 -or $e.StdoutSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $e.StderrSha256 -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Invalid native read evidence'}
   if($e.Status -ceq 'NATIVE_EMPTY_DUMP' -and $op -ceq 'WINSOCK_DUMP' -and $e.ContentPresent -is [bool] -and -not $e.ContentPresent){return (New-ResetReview 'BLOCKED_NATIVE_EMPTY_DUMP' 'Winsock dump has no substantive evidence; not a backup')}
   if($e.Status -cne 'OBSERVED_READ_ONLY' -or $e.ContentPresent -isnot [bool] -or -not $e.ContentPresent -or $e.StdoutBytes -le 0 -or $e.StdoutBytes -gt 16777216){throw 'Native read incomplete'}
  }
  New-ResetReview 'PREFLIGHT_REVIEW_ONLY' 'Recorded baseline eligible for further review; no dispatch authorization'
 }catch{New-ResetReview 'BLOCKED_PREFLIGHT' $_.Exception.Message}
}
function Get-ResetPostBootReview {
 [CmdletBinding()]param($Before,$After,$AfterDns,$CaptureReview,[Parameter(Mandatory)][string]$CommandReportedUTC)
 try{
  if($CaptureReview.Status -cne 'COMMAND_REPORTED_PENDING_REBOOT_REVIEW'){throw 'Native command not cleanly reported; retain partial result'}
  if($CaptureReview.RepairAuthorized -isnot [bool] -or $CaptureReview.RepairAuthorized -or $CaptureReview.RepairCertified -isnot [bool] -or $CaptureReview.RepairCertified -or $CaptureReview.UnlockAuthorized -isnot [bool] -or $CaptureReview.UnlockAuthorized -or $CaptureReview.RetryAuthorized -isnot [bool] -or $CaptureReview.RetryAuthorized){throw 'Invalid capture scope'}
  $cmd=[datetimeoffset]::Parse($CommandReportedUTC).UtcDateTime
  $beforeEnd=[datetimeoffset]::Parse([string]$Before.FinishedUTC).UtcDateTime
  if($CommandReportedUTC -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z\z' -or $cmd -lt $beforeEnd -or $cmd -gt [datetimeoffset]::Parse([string]$After.StartedUTC).UtcDateTime){throw 'Command chronology invalid'}
  $c=Compare-NetworkConfigurationEvidence $Before $After
  if($c.Status -ceq 'BLOCKED'){throw ('Profile not comparable: '+$c.Reason)}
  if(-not $c.RebootObserved){return (New-ResetReview 'PENDING_REBOOT_REVIEW' 'No later boot observed')}
  $boot=[datetimeoffset]::Parse([string]$After.BootUTC).UtcDateTime
  if($boot -le $cmd){throw 'Boot does not follow command report'}
  if($c.Status -cne 'RECORDED_SETTINGS_UNCHANGED'){return (New-ResetReview 'POST_BOOT_DIFFERENCE_REVIEW' $c.Status)}
  if($AfterDns.Assessment.Status -cne 'HEALTHY_OBSERVED' -or $AfterDns.Assessment.RepairAuthorized -isnot [bool] -or $AfterDns.Assessment.RepairAuthorized -or $AfterDns.Assessment.MutationCommands -ne 0){throw 'Post-boot connectivity not healthy'}
  $start=[datetimeoffset]::Parse([string]$AfterDns.StartedUTC).UtcDateTime;$end=[datetimeoffset]::Parse([string]$AfterDns.FinishedUTC).UtcDateTime
  if((Get-StandaloneDnsAssessment (Get-NetworkTopology $After.Inventory) @($AfterDns.Tcp) @($AfterDns.Dns)).Status -cne 'HEALTHY_OBSERVED'){throw 'Post-boot TCP/DNS evidence not correlated'}
  if($start -lt $boot -or $end -lt $start -or $end -gt [datetimeoffset]::Parse([string]$After.StartedUTC).UtcDateTime){throw 'Post-boot DNS chronology invalid'}
  New-ResetReview 'POST_BOOT_OBSERVED_REVIEW' 'Recorded settings and connectivity observed after reboot; no repair or restoration certification'
 }catch{New-ResetReview 'POST_BOOT_UNCERTAIN_REVIEW' $_.Exception.Message}
}
Export-ModuleMember -Function Get-ResetCaptureReview,Get-ResetPreflightReview,Get-ResetPostBootReview
