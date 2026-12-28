# Synthetic bytes only; no native reset or registry access.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'GlobalResetReview.psm1') -Force
$script:pass=0
function Bytes([string]$s){return ,([Text.Encoding]::ASCII.GetBytes($s))}
function Cap([int]$rc,[byte[]]$o=@(),[byte[]]$e=@(),[byte[]]$l=@(),[string]$mode='TCPIP',[string]$failure=''){
 Get-ResetCaptureReview -Mode $mode -Capture ([pscustomobject]@{ExitCode=$rc;StdoutBytes=[long]$o.Length;StderrBytes=[long]$e.Length}) -Stdout $o -Stderr $e -ResetLog $l -Failure $failure
}
function Check([string]$name,$r,[string]$status,[bool]$verified,[string]$logState='',[bool]$denied=$false){
 if($r.Status -cne $status -or $r.CaptureVerified -cne $verified){throw "FAIL $name $($r|ConvertTo-Json -Depth 8 -Compress)"}
 foreach($k in 'RepairAuthorized','RepairCertified','RetryAuthorized','UnlockAuthorized','Restorable'){if($r.$k -isnot [bool] -or $r.$k){throw "Unsafe authority $name $k"}}
 if($r.MutationCommands -ne 0){throw 'Mutation count'}
 if($verified){$d=$r.CaptureDetails;if($d.ResetLogState -cne $logState -or $d.AccessDeniedMessageObserved -cne $denied -or $d.FailureTarget -cne 'NOT_IDENTIFIED'){throw "Invalid details $name"};foreach($k in 'StdoutSHA256','StderrSHA256','ResetLogSHA256'){if($d.$k -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid hash'}}}elseif($null -ne $r.CaptureDetails){throw 'Unverified details'}
 $script:pass++;Write-Output "PASS $name"
}
$stdout=Bytes "Synthetic component A completed.`r`nAccesso negato.`r`n"
$log=Bytes 'synthetic reset log';$out=Bytes 'synthetic stdout'
$r=Cap 1 $stdout;Check 'NONZERO_DENIED_EMPTY_LOG' $r NATIVE_NONZERO_REVIEW $true EMPTY $true
if($r.CaptureDetails.NativeExitCode -ne 1 -or $r.CaptureDetails.StdoutBytes -ne $stdout.Length -or $r.CaptureDetails.ResetLogSHA256 -cne 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'){throw 'Invalid byte evidence'}
Check 'NONZERO_NO_HINT' (Cap 1 $out) NATIVE_NONZERO_REVIEW $true EMPTY
Check 'ZERO_DENIED_DESPITE_LOG' (Cap 0 $stdout @() $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
Check 'DENIED_IN_LOG' (Cap 0 $out @() (Bytes 'Access is denied.')) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
Check 'DENIED_IN_STDERR' (Cap 0 $out (Bytes 'Access denied.') $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
Check 'ZERO_CLEAN_COMMAND_ONLY' (Cap 0 $out @() $log) COMMAND_REPORTED_PENDING_REBOOT_REVIEW $true PRESENT_UNVERIFIED_CONTENT
Check 'ZERO_EMPTY_LOG' (Cap 0 $out) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true EMPTY
Check 'ZERO_BLANK_LOG' (Cap 0 $out @() @(13,10,32)) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true NO_SUBSTANTIVE_BYTES
Check 'STDOUT_EMPTY' (Cap 0 @() @() $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT
Check 'UTF8_BOM_DENIAL' (Cap 0 ([byte[]](@(239,187,191)+$stdout)) @() $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
$le=[byte[]](@(255,254)+[Text.Encoding]::Unicode.GetBytes('Accesso negato.'))
Check 'UTF16LE_DENIAL' (Cap 0 $le @() $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
$be=[byte[]](@(254,255)+[Text.Encoding]::BigEndianUnicode.GetBytes('Access is denied.'))
Check 'UTF16BE_DENIAL' (Cap 0 $be @() $log) NATIVE_OUTPUT_UNCERTAIN_REVIEW $true PRESENT_UNVERIFIED_CONTENT $true
$unknown=[byte[]](@(255,13,10)+$stdout);$r=Cap 1 $unknown;Check 'OEM_UNKNOWN_EXACT_ASCII_HINT' $r NATIVE_NONZERO_REVIEW $true EMPTY $true
if($r.CaptureDetails.StdoutHint.Encoding -cne 'UNVERIFIED'){throw 'False encoding claim'}
$r=Cap 1 @(255,0,254);Check 'UNKNOWN_ENCODING_NO_ABSENCE_CLAIM' $r NATIVE_NONZERO_REVIEW $true EMPTY
if($r.CaptureDetails.StdoutHint.AccessDenied -cne 'UNKNOWN_ENCODING'){throw 'False absence claim'}
Check 'NEGATED_PHRASE_NOT_MARKER' (Cap 1 (Bytes 'No access denied errors observed')) NATIVE_NONZERO_REVIEW $true EMPTY
Check 'WINSOCK_LOG_NOT_APPLICABLE' (Cap 0 $out @() @() WINSOCK) COMMAND_REPORTED_PENDING_REBOOT_REVIEW $true NOT_APPLICABLE
Check 'WINSOCK_UNEXPECTED_LOG' (Cap 0 $out @() $log WINSOCK) RESULT_UNCERTAIN $false
Check 'TIMEOUT_NO_CAPTURE_CERT' (Cap 0 $out @() $log TCPIP TIMEOUT) RESULT_UNCERTAIN $false
Check 'MISMATCH_COUNT' (Get-ResetCaptureReview TCPIP ([pscustomobject]@{ExitCode=0;StdoutBytes=[long]99;StderrBytes=[long]0}) $out) RESULT_UNCERTAIN $false
Check 'INVALID_RC_TYPE' (Get-ResetCaptureReview TCPIP ([pscustomobject]@{ExitCode='0';StdoutBytes=[long]$out.Length;StderrBytes=[long]0}) $out) RESULT_UNCERTAIN $false
Write-Output "TOTAL=$script:pass PASS=$script:pass FAIL=0"
