# Read-only interpretation. A nonempty or unknown value always blocks mutation.
Set-StrictMode -Version Latest
function Get-PendingRenameValueStatus {
 [CmdletBinding()]param([string]$Name,[object]$Present,[AllowNull()][object]$Kind,[AllowNull()][object]$Value)
 $r=[ordered]@{Status='UNKNOWN';Name=$Name;Entries=$null;Pairs=$null;NonEmpty=$null;Clear=$false;Reason='Registro non verificabile'}
 if($Name -cnotin @('PendingFileRenameOperations','PendingFileRenameOperations2') -or $Present -isnot [bool]){return [pscustomobject]$r}
 if(-not $Present){if($null -eq $Kind -and $null -eq $Value){$r.Status='CLEAR';$r.Clear=$true;$r.Entries=0;$r.Pairs=0;$r.NonEmpty=0;$r.Reason='Valore assente'};return [pscustomobject]$r}
 if($Kind -isnot [string] -or $Kind -cne 'MultiString' -or $Value -isnot [string[]]){return [pscustomobject]$r}
 $r.Entries=$Value.Count;$r.NonEmpty=@($Value|Where-Object {$null -ne $_ -and $_.Length -gt 0}).Count
 if(@($Value|Where-Object {$null -eq $_}).Count -gt 0){return [pscustomobject]$r}
 if($r.NonEmpty -eq 0){$r.Status='CLEAR';$r.Clear=$true;$r.Pairs=0;$r.Reason='Nessuna operazione non vuota';return [pscustomobject]$r}
 $r.Status='PENDING';$r.Reason='Riavviare normalmente e ripetere il controllo; non cancellare i valori del registro'
 if(($Value.Count % 2) -eq 0){$valid=$true;for($i=0;$i -lt $Value.Count;$i+=2){if([string]::IsNullOrEmpty($Value[$i])){$valid=$false;break}};if($valid){$r.Pairs=[int]($Value.Count/2)}}
 [pscustomobject]$r
}
Export-ModuleMember -Function Get-PendingRenameValueStatus
