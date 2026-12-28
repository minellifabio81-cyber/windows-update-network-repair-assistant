$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkRepairLifecycle.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
$cases=@(
 @{Name='blocked';A='NONE';E=@('PREPARED','BLOCKED');J=$true;S='BLOCKED';R=$false;I=$false},
 @{Name='cancel';A='RENEW';E=@('PREPARED','CANCELLED');J=$true;S='CANCELLED';R=$false;I=$false},
 @{Name='dry';A='WINSOCK';E=@('PREPARED','DRY_RUN');J=$true;S='DRY_RUN';R=$false;I=$false},
 @{Name='late_guard';A='RENEW';E=@('PREPARED','AUTHORIZED','BLOCKED');J=$true;S='BLOCKED';R=$false;I=$false},
 @{Name='late_cancel';A='FLUSH_DNS';E=@('PREPARED','AUTHORIZED','CANCELLED');J=$true;S='CANCELLED';R=$false;I=$false},
 @{Name='complete';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$true;S='SIMULATED_SUCCESS';R=$false;I=$true},
 @{Name='dns_complete';A='FLUSH_DNS';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$true;S='SIMULATED_SUCCESS';R=$false;I=$true},
 @{Name='reboot';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_REBOOT','POST_VERIFIED','PENDING_REBOOT');J=$true;S='PENDING_REBOOT';R=$true;I=$true},
 @{Name='native_failure';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_FAILED','STOP_PARTIAL');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='post_failure';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_UNCONFIRMED','STOP_PARTIAL');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='crash_after_intent';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='missing_commit';A='FLUSH_DNS';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='missing_consent';A='RENEW';E=@('PREPARED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='duplicate';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$true;S='PARTIAL';R=$true;I=$true},
 @{Name='unverified_journal';A='RENEW';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$false;S='UNKNOWN';R=$true;I=$true},
 @{Name='global_rejected';A='TCPIP';E=@('PREPARED','AUTHORIZED','INTENT','COMMAND_OK','POST_VERIFIED','COMMIT');J=$true;S='UNKNOWN';R=$true;I=$true},
 @{Name='empty';A='RENEW';E=@();J=$true;S='UNKNOWN';R=$true;I=$false},
 @{Name='invalid_type';A='RENEW';E=@('PREPARED',1);J=$true;S='UNKNOWN';R=$true;I=$false},
 @{Name='case';A='RENEW';E=@('PREPARED','authorized');J=$true;S='UNKNOWN';R=$true;I=$false},
 @{Name='journal_string';A='RENEW';E=@('PREPARED','BLOCKED');J='true';S='UNKNOWN';R=$true;I=$false},
 @{Name='wrong_action_with_intent';A='OTHER';E=@('PREPARED','INTENT');J=$true;S='UNKNOWN';R=$true;I=$true},
 @{Name='wrong_flag_with_intent';A='RENEW';E=@('PREPARED','INTENT');J=1;S='UNKNOWN';R=$true;I=$true}
)
foreach($c in $cases){
 $r=Get-NetworkRepairLifecycle -Action $c.A -Events $c.E -JournalVerified $c.J
 Check ($c.Name+'_status') $r.Status $c.S
 Check ($c.Name+'_recovery') $r.RecoveryRequired $c.R
 Check ($c.Name+'_intent') $r.IntentSeen $c.I
 Check ($c.Name+'_no_auth') $r.RepairAuthorized $false
 Check ($c.Name+'_no_native') $r.NativeCertified $false
 Check ($c.Name+'_no_commands') $r.MutationCommands 0
}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
