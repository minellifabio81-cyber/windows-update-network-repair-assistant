$ErrorActionPreference='Stop'
$module=Import-Module (Join-Path $PSScriptRoot '../Integration/BoundedNativeCapture.psm1') -Force -PassThru
$p=0;$f=0
function Check($name,$ok){if($ok){$script:p++;"PASS $name"}else{$script:f++;"FAIL $name"}}
function Trial([string]$Code,[int]$Limit=65536,[int]$Timeout=12,[switch]$InspectFailure){
 $exe=if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'}else{Join-Path $PSHOME 'pwsh'}
 $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code));$si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
 $o=[IO.MemoryStream]::new();$e=[IO.MemoryStream]::new();$sw=[Diagnostics.Stopwatch]::StartNew();$r=$null;$errorText=''
 try{
  $inspect=if($InspectFailure){{throw 'FIXTURE_INSPECTION_FAILED'}}else{$null}
  try{$r=& $module {param($si,$o,$e,$limit,$timeout,$inspect) Invoke-BoundedNativeProcess -StartInfo $si -Stdout $o -Stderr $e -MaxBytes $limit -TimeoutSeconds $timeout -Inspect $inspect} $si $o $e $Limit $Timeout $inspect}catch{$errorText=$_.Exception.Message}
  [pscustomobject]@{Result=$r;Error=$errorText;Out=$o.ToArray();Err=$e.ToArray();Elapsed=$sw.Elapsed.TotalSeconds}
 }finally{$o.Dispose();$e.Dispose()}
}
$r=Trial '[Console]::OpenStandardOutput().Write([byte[]](0,1,128,255),0,4);exit 0'
Check 'raw_binary_preserved' ($r.Error -eq '' -and ($r.Out -join ',') -ceq '0,1,128,255')
Check 'rc_zero' ($r.Result.ExitCode -eq 0)
Check 'raw_counts' ($r.Result.StdoutBytes -eq 4 -and $r.Result.StderrBytes -eq 0 -and $r.Result.StdoutBytes -is [long])
$r=Trial '[Console]::Out.Write("native out");[Console]::Error.Write("native err");exit 5'
Check 'nonzero_preserved' ($r.Error -eq '' -and $r.Result.ExitCode -eq 5)
Check 'both_pipes' ([Text.Encoding]::UTF8.GetString($r.Out) -eq 'native out' -and [Text.Encoding]::UTF8.GetString($r.Err) -eq 'native err')
$r=Trial '$o=[Console]::OpenStandardOutput();$e=[Console]::OpenStandardError();$b=[byte[]]::new(8192);for($i=0;$i -lt 8;$i++){$o.Write($b,0,$b.Length);$e.Write($b,0,$b.Length)};exit 0'
Check 'both_exact_limit' ($r.Error -eq '' -and $r.Out.Length -eq 65536 -and $r.Err.Length -eq 65536)
$r=Trial '$b=[byte[]]::new(65537);[Console]::OpenStandardOutput().Write($b,0,$b.Length);exit 0'
Check 'stdout_limit' ($r.Error -eq 'NATIVE_CAPTURE_STDOUT_LIMIT_RESULT_UNCERTAIN' -and $null -eq $r.Result -and $r.Out.Length -le 65536)
$r=Trial '$b=[byte[]]::new(65537);[Console]::OpenStandardError().Write($b,0,$b.Length);exit 0'
Check 'stderr_limit' ($r.Error -eq 'NATIVE_CAPTURE_STDERR_LIMIT_RESULT_UNCERTAIN' -and $null -eq $r.Result -and $r.Err.Length -le 65536)
$r=Trial 'Start-Sleep -Seconds 30' -Timeout 2
Check 'timeout' ($r.Error -eq 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN' -and $null -eq $r.Result -and $r.Elapsed -lt 10)
$r=Trial '[Console]::Out.Write("before");[Console]::Out.Flush();Start-Sleep -Seconds 30' -Timeout 4
Check 'partial_preserved' ($r.Error -eq 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN' -and [Text.Encoding]::UTF8.GetString($r.Out) -eq 'before' -and $null -eq $r.Result)
$r=Trial 'Start-Sleep -Seconds 30' -InspectFailure
Check 'inspection_exception' ($r.Error -eq 'FIXTURE_INSPECTION_FAILED' -and $null -eq $r.Result -and $r.Elapsed -lt 10)
$r=Trial 'exit 0'
Check 'empty_not_invented' ($r.Error -eq '' -and $r.Result.ExitCode -eq 0 -and $r.Out.Length -eq 0 -and $r.Err.Length -eq 0)
Check 'private_process_helper' (-not [bool](Get-Command Invoke-BoundedNativeProcess -ErrorAction SilentlyContinue))
$blocked=$false;try{Get-NetworkNativeReadEvidence -Operation 'RESET'|Out-Null}catch{$blocked=$true};Check 'no_reset_dispatch' $blocked
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){$blocked=$false;try{Get-NetworkNativeReadEvidence -Operation WINSOCK_CATALOG|Out-Null}catch{$blocked=$_.Exception.Message -eq 'WINDOWS_51_X64_REQUIRED'};Check 'nonwindows_denied' $blocked}else{Check 'native_read_not_called_in_fixture' $true}
foreach($case in @(
 @{Name='blank_crlf';Bytes=[byte[]](13,10);Expected=$false},
 @{Name='blank_empty';Bytes=[byte[]]@();Expected=$false},
 @{Name='blank_utf8_bom';Bytes=[byte[]](239,187,191,32,13,10);Expected=$false},
 @{Name='blank_utf16';Bytes=[byte[]](255,254,13,0,10,0);Expected=$false},
 @{Name='meaningful_ascii';Bytes=[byte[]](65,13,10);Expected=$true},
 @{Name='meaningful_oem';Bytes=[byte[]](130,13,10);Expected=$true}
)){
 $actual=& $module {param($bytes) Test-NativeEvidenceContent $bytes} $case.Bytes
 Check $case.Name ($actual -eq $case.Expected)
}
foreach($case in @(
 @{Name='catalog_nonempty';Op='WINSOCK_CATALOG';RC=0;Err=0;Present=$true;Expected='OBSERVED_READ_ONLY'},
 @{Name='dump_nonempty';Op='WINSOCK_DUMP';RC=0;Err=0;Present=$true;Expected='OBSERVED_READ_ONLY'},
 @{Name='dump_native_empty';Op='WINSOCK_DUMP';RC=0;Err=0;Present=$false;Expected='NATIVE_EMPTY_DUMP'},
 @{Name='catalog_empty';Op='WINSOCK_CATALOG';RC=0;Err=0;Present=$false;Expected='REVIEW_REQUIRED'},
 @{Name='tcpip_empty';Op='TCPIP_INTERFACE_DUMP';RC=0;Err=0;Present=$false;Expected='REVIEW_REQUIRED'},
 @{Name='dump_nonzero';Op='WINSOCK_DUMP';RC=1;Err=0;Present=$false;Expected='NATIVE_READ_ERROR'},
 @{Name='dump_stderr';Op='WINSOCK_DUMP';RC=0;Err=1;Present=$false;Expected='NATIVE_READ_ERROR'},
 @{Name='content_with_error';Op='WINSOCK_CATALOG';RC=1;Err=0;Present=$true;Expected='NATIVE_READ_ERROR'}
)){
 $actual=& $module {param($c) Get-NativeReadClassification $c.Op $c.RC $c.Err $c.Present} $case
 Check $case.Name ($actual -ceq $case.Expected)
}
# Exercise actual transport and pure classifier with a harmless stand-in, never DNS mutation.
$marker=[Text.Encoding]::ASCII.GetBytes('NRA_DNS_COMMAND_REPORTED')
$empty=[byte[]]@();$valid=[pscustomobject]@{ExitCode=0;StdoutBytes=[long]$marker.Length;StderrBytes=0L}
function MutationReview($c,[byte[]]$o,[byte[]]$e,[string]$failure){& $module {param($c,$o,$e,$f)Get-NativeMutationTransportReview $c $o $e $f} $c $o $e $failure}
function MutationCheck($name,$result,$status,$reason){Check $name ($result.Status -ceq $status -and $result.Reason -ceq $reason -and -not $result.RepairCertified -and -not $result.RetryAuthorized -and -not $result.UnlockAuthorized)}
MutationCheck 'mutation_exact_marker' (MutationReview $valid $marker $empty '') 'COMMAND_REPORTED_REVIEW' 'EXACT_WORKER_MARKER'
MutationCheck 'mutation_missing_capture' (MutationReview $null $marker $empty '') 'RESULT_UNCERTAIN' 'CAPTURE_INCOMPLETE'
MutationCheck 'mutation_malformed_capture' (MutationReview ([pscustomobject]@{ExitCode=0}) $marker $empty '') 'RESULT_UNCERTAIN' 'CAPTURE_INCOMPLETE'
MutationCheck 'mutation_array_capture' (MutationReview @($valid,$valid) $marker $empty '') 'RESULT_UNCERTAIN' 'CAPTURE_INCOMPLETE'
MutationCheck 'mutation_string_exit' (MutationReview ([pscustomobject]@{ExitCode='0';StdoutBytes=[long]$marker.Length;StderrBytes=0L}) $marker $empty '') 'RESULT_UNCERTAIN' 'CAPTURE_INCOMPLETE'
MutationCheck 'mutation_count_mismatch' (MutationReview $valid $empty $empty '') 'RESULT_UNCERTAIN' 'CAPTURE_INCOMPLETE'
MutationCheck 'mutation_nonzero' (MutationReview ([pscustomobject]@{ExitCode=5;StdoutBytes=[long]$marker.Length;StderrBytes=0L}) $marker $empty '') 'RESULT_UNCERTAIN' 'NONZERO_EXIT'
MutationCheck 'mutation_stderr' (MutationReview ([pscustomobject]@{ExitCode=0;StdoutBytes=[long]$marker.Length;StderrBytes=1L}) $marker ([byte[]](65)) '') 'RESULT_UNCERTAIN' 'STDERR_PRESENT'
MutationCheck 'mutation_extra_output' (MutationReview ([pscustomobject]@{ExitCode=0;StdoutBytes=[long]($marker.Length+1);StderrBytes=0L}) ([byte[]]($marker+10)) $empty '') 'RESULT_UNCERTAIN' 'INVALID_MARKER'
$wrong=[byte[]]$marker.Clone();$wrong[0]=0
MutationCheck 'mutation_wrong_marker' (MutationReview $valid $wrong $empty '') 'RESULT_UNCERTAIN' 'INVALID_MARKER'
MutationCheck 'mutation_timeout_even_with_marker' (MutationReview $valid $marker $empty 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN') 'RESULT_UNCERTAIN' 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN'
MutationCheck 'mutation_termination_uncertain' (MutationReview $null $empty $empty 'NATIVE_CAPTURE_TERMINATION_UNCONFIRMED') 'RESULT_UNCERTAIN' 'NATIVE_CAPTURE_TERMINATION_UNCONFIRMED'
$trial=Trial '$b=[Text.Encoding]::ASCII.GetBytes("NRA_DNS_COMMAND_REPORTED");[Console]::OpenStandardOutput().Write($b,0,$b.Length);exit 0'
MutationCheck 'mutation_real_child_fixture' (MutationReview $trial.Result $trial.Out $trial.Err $trial.Error) 'COMMAND_REPORTED_REVIEW' 'EXACT_WORKER_MARKER'
$trial=Trial '$b=[Text.Encoding]::ASCII.GetBytes("NRA_DNS_COMMAND_REPORTED");[Console]::OpenStandardOutput().Write($b,0,$b.Length);[Console]::OpenStandardOutput().Flush();Start-Sleep -Seconds 30' -Timeout 4
MutationCheck 'mutation_real_timeout_fixture' (MutationReview $trial.Result $trial.Out $trial.Err $trial.Error) 'RESULT_UNCERTAIN' 'NATIVE_CAPTURE_TIMEOUT_RESULT_UNCERTAIN'
Check 'mutation_classifier_private' (-not [bool](Get-Command Get-NativeMutationTransportReview -ErrorAction SilentlyContinue))
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
