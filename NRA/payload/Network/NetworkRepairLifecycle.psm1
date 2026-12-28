# Pure lifecycle projection, no privileged IO or native repair commands.
# A simulated trace can never attest a Windows protected journal or authorize repair.
Set-StrictMode -Version Latest
function Get-NetworkRepairLifecycle {
 [CmdletBinding()]param([Parameter(Mandatory)][object]$Action,[Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Events,[Parameter(Mandatory)][object]$JournalVerified)
 $r=[ordered]@{Status='UNKNOWN';Reason='Sequenza non verificabile';RecoveryRequired=$true;IntentSeen=$false;RepairAuthorized=$false;NativeCertified=$false;MutationCommands=0}
 # Even a corrupt journal with an intent must retain the possibility of a mutation.
 $r.IntentSeen=[bool](@($Events | Where-Object {$_ -is [string] -and $_ -ceq 'INTENT'}).Count)
 if($Action -isnot [string] -or $Action -cnotin @('NONE','RENEW','FLUSH_DNS','RELEASE','WINSOCK','TCPIP') -or $JournalVerified -isnot [bool]){return [pscustomobject]$r}
 if(-not $JournalVerified -or $Events.Count -eq 0 -or $Events.Count -gt 7){return [pscustomobject]$r}
 foreach($event in $Events){if($event -isnot [string] -or $event -cnotmatch '^[A-Z_]+$'){return [pscustomobject]$r}}
 $seq=$Events -join '|'
 if($seq -ceq 'PREPARED|BLOCKED'){$r.Status='BLOCKED';$r.Reason='Prerequisiti non soddisfatti';$r.RecoveryRequired=$false;return [pscustomobject]$r}
 if($seq -ceq 'PREPARED|CANCELLED'){$r.Status='CANCELLED';$r.Reason='Consenso non prestato';$r.RecoveryRequired=$false;return [pscustomobject]$r}
 if($seq -ceq 'PREPARED|DRY_RUN'){$r.Status='DRY_RUN';$r.Reason='Simulazione senza interventi';$r.RecoveryRequired=$false;return [pscustomobject]$r}
 # Only the two minimal proposed actions have a modeled lifecycle.
 if($Action -cnotin @('RENEW','FLUSH_DNS')){return [pscustomobject]$r}
 switch -CaseSensitive ($seq){
  'PREPARED|AUTHORIZED|BLOCKED' {$r.Status='BLOCKED';$r.Reason='Guardia finale non superata';$r.RecoveryRequired=$false}
  'PREPARED|AUTHORIZED|CANCELLED' {$r.Status='CANCELLED';$r.Reason='Consenso revocato prima dell''intento';$r.RecoveryRequired=$false}
  'PREPARED|AUTHORIZED|INTENT|COMMAND_OK|POST_VERIFIED|COMMIT' {$r.Status='SIMULATED_SUCCESS';$r.Reason='Sequenza completa solo nella simulazione';$r.RecoveryRequired=$false}
  'PREPARED|AUTHORIZED|INTENT|COMMAND_REBOOT|POST_VERIFIED|PENDING_REBOOT' {$r.Status='PENDING_REBOOT';$r.Reason='Riavvio e verifica finale ancora necessari'}
  'PREPARED|AUTHORIZED|INTENT|COMMAND_FAILED|STOP_PARTIAL' {$r.Status='PARTIAL';$r.Reason='Comando non completato con certezza'}
  'PREPARED|AUTHORIZED|INTENT|COMMAND_OK|POST_UNCONFIRMED|STOP_PARTIAL' {$r.Status='PARTIAL';$r.Reason='Esito successivo all''intervento non confermato'}
  default {if($r.IntentSeen){$r.Status='PARTIAL';$r.Reason='Intenzione presente senza conclusione valida'}}
 }
 [pscustomobject]$r
}
Export-ModuleMember -Function Get-NetworkRepairLifecycle
