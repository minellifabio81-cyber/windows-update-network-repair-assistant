Set-StrictMode -Version Latest
function Get-NetworkAssessment {
 [CmdletBinding()]param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)]$After,[Parameter(Mandatory)]$Evidence)
 # All live attestations are unavailable in this read-only build. Never use
 # successful diagnostic observations as permission to execute a repair.
 $r=[ordered]@{Status='UNKNOWN';Reason='Percorso non verificabile';Tcp='UNKNOWN';Dns='UNKNOWN';RepairAuthorized=$false;MutationCommands=0;ProposedAction='NONE'}
 try {
  if($Before.Status -ne 'CANDIDATE' -or $After.Status -ne 'CANDIDATE'){return [pscustomobject]$r}
  foreach($field in @('InterfaceIndex','InterfaceGuid','InterfaceAlias','SourceIPv4','Gateway','Mode')){
   if($null -eq $Before.$field -or $Before.$field -cne $After.$field){$r.Reason='Topologia cambiata durante le prove';return [pscustomobject]$r}
  }
  if((@($Before.Dns) -join '|') -cne (@($After.Dns) -join '|')){$r.Reason='DNS configurato cambiato durante le prove';return [pscustomobject]$r}
  if($Evidence.Status -notin @('OBSERVED_OK','INCONCLUSIVE') -or $Evidence.PathMatched -isnot [bool] -or -not $Evidence.PathMatched){return [pscustomobject]$r}
  $r.Tcp=$Evidence.Tcp;$r.Dns=$Evidence.Dns
  if($Evidence.Status -eq 'OBSERVED_OK' -and $Evidence.Tcp -eq 'PASS' -and $Evidence.Dns -eq 'PASS'){
   $r.Status='OBSERVED_OK';$r.Reason='TCP e risposta DNS di sistema osservati; nessun intervento consigliato. Il DNS non è vincolato alla scheda.'
  }else{$r.Status='INCONCLUSIVE';$r.Reason='Prove parziali: non dimostrano un guasto locale.'}
 }catch{$r.Status='UNKNOWN';$r.Tcp='UNKNOWN';$r.Dns='UNKNOWN';$r.Reason='Evidenza incoerente o incompleta'}
 [pscustomobject]$r
}
Export-ModuleMember -Function Get-NetworkAssessment
