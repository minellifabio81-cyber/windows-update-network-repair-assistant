# Windows PowerShell 5.1 x64, ordinary user. No repair commands in this build.
[CmdletBinding()]
param([ValidateSet('Menu','Diagnosis','Simulation','EncodingTest')][string]$Mode='Menu')
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess){Write-Host 'Richiesto Windows PowerShell 5.1 x64.';exit 20}
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Host 'Avviare senza privilegi di amministratore: questa versione è solo diagnostica.';exit 21}
$w=$null;$rc=0
function Invoke-ReadJob([scriptblock]$Block,[object[]]$Arguments,[int]$Timeout){
 Invoke-BoundedReadProvider -Block $Block -Arguments $Arguments -Timeout $Timeout
}
function Log([AllowEmptyString()][string]$s,[switch]$Quiet){Write-NetworkLine -Writer $w -Message $s -Quiet:$Quiet}
function Inventory {
 $raw=Invoke-ReadJob -Block {param($Path) $ErrorActionPreference='Stop'; & $Path} -Arguments @((Join-Path $PSScriptRoot 'NetworkInventory_ReadOnly.ps1')) -Timeout 120
 ConvertFrom-Json -InputObject ([string]$raw)
}
function Diagnosis {
 Log '=== DIAGNOSTICA RETE - SOLA LETTURA ==='
 Log '[1/8] Acquisizione inventario in corso...'
 $report=Inventory
 $before=Get-NetworkTopology $report
 Log ('Inventario: '+$report.InventoryStatus+' | Topologia: '+$before.Status)
 Log ('Inventario JSON: '+($report | ConvertTo-Json -Compress -Depth 10)) -Quiet
 Log ('[2/8] Selezione interfaccia: '+$before.Status)
 if($before.Status -ne 'CANDIDATE'){Log ('Motivo: '+$before.Reason);Log ('Stato IPv4: '+$before.IPv4);if($before.IPv4 -ceq 'APIPA' -and $before.Mode -ceq 'DHCP'){Log 'APIPA rilevato: verificare disponibilità DHCP. Usare [6] per acquisire il profilo completo; nessun rinnovo automatico.'};Log 'Controlli successivi non eseguiti: percorso non verificabile.';Log 'Riparazioni autorizzate: NO. Comandi di modifica: 0.';return 2}
 Log ('[3/8] Interfaccia: '+$before.InterfaceAlias+' | Modalità: '+$before.Mode+' | IPv4: '+$before.SourceIPv4)
 Log ('[4/8] Gateway della route predefinita: '+$before.Gateway+' (inventario, non prova ping)')
 $tcp=@();$step=4
 foreach($target in @('1.1.1.1','8.8.8.8')){
  $step++;Log ('['+$step+'/8] Prova TCP '+$target+':443 in corso...')
  try{
   $v=Invoke-ReadJob -Block {param($Target) $ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$t=Test-NetConnection -ComputerName $Target -Port 443 -WarningAction SilentlyContinue -ErrorAction Stop
     if($null -eq $t -or $t.TcpTestSucceeded -isnot [bool]){throw 'Invalid native TCP result'}
     $src=$t.SourceAddress
     if($null -ne $src -and $null -ne $src.PSObject.Properties['IPAddress']){$src=$src.IPAddress}
     [pscustomobject]@{RemoteAddress=[string]$t.RemoteAddress;Port=[int]$t.RemotePort;InterfaceAlias=[string]$t.InterfaceAlias;SourceAddress=[string]$src;TcpTestSucceeded=$t.TcpTestSucceeded}
   } -Arguments @($target) -Timeout 60
   # Select only the contract fields, excluding remoting metadata.
   $v=$v | Select-Object RemoteAddress,Port,InterfaceAlias,SourceAddress,TcpTestSucceeded
   $tcp+=@($v);Log ('TCP: '+($v | ConvertTo-Json -Compress)) -Quiet
   Log ('      TCP: '+$(if($v.TcpTestSucceeded -is [bool] -and $v.TcpTestSucceeded){'risposta osservata'}else{'non confermato'})+' | Interfaccia: '+$v.InterfaceAlias+' | Sorgente: '+$v.SourceAddress)
  }catch{Log ('TCP '+$target+' non verificabile: '+$_.Exception.Message)}
 }
 Log '[7/8] Risoluzione DNS di sistema in corso...'
 $dns=$null
 try{
  $dns=Invoke-ReadJob -Block {$ErrorActionPreference='Stop';$rows=@(Resolve-DnsName -Name www.microsoft.com -Type A -DnsOnly -NoHostsFile -ErrorAction Stop);[pscustomobject]@{Query='www.microsoft.com';Type='A';DnsOnly=$true;NoHostsFile=$true;Answers=@($rows | Where-Object Type -eq A | ForEach-Object {[string]$_.IPAddress})}} -Arguments @() -Timeout 40
  $dns=$dns | Select-Object Query,Type,DnsOnly,NoHostsFile,Answers
  Log ('DNS di sistema: '+($dns | ConvertTo-Json -Compress)) -Quiet
  Log ('      Risposte IPv4 osservate: '+@($dns.Answers).Count+' (DNS non vincolato alla scheda)')
 }catch{Log ('DNS non verificabile: '+$_.Exception.Message)}
 Log '[8/8] Nuovo inventario e correlazione delle evidenze in corso...'
 $afterReport=Inventory;$after=Get-NetworkTopology $afterReport
 $routes=@(($afterReport.Sections | Where-Object Name -eq IPv4Routes).Rows | Where-Object DestinationPrefix -eq '0.0.0.0/0')
 $route=if($routes.Count -eq 1){$routes[0]}else{$null}
 $e=Get-NetworkEvidence -Topology $before -Evidence ([pscustomobject]@{Route=$route;Tcp=$tcp;Dns=$dns})
 $result=Get-NetworkAssessment -Before $before -After $after -Evidence $e
 Log ('Inventario finale JSON: '+($afterReport | ConvertTo-Json -Compress -Depth 10)) -Quiet
 Log ('Esito: '+$result.Status+' | '+$result.Reason)
 if($result.Status -eq 'OBSERVED_OK'){Log 'RETE OPERATIVA nei controlli eseguiti. Nessun intervento consigliato.'}else{Log 'CONNETTIVITÀ NON CONFERMATA. Nessun guasto locale dimostrato.'}
 Log 'Dettagli tecnici completi disponibili nel log.'
 Log 'Riparazioni autorizzate: NO. Comandi di modifica: 0.'
 if($result.Status -eq 'OBSERVED_OK'){return 0};return 2
}
function Simulate {
 Log '=== SIMULAZIONE - NESSUNA MODIFICA ==='
 $defaults=@{Inventory='OK';Adapters='SINGLE';Mode='DHCP';IPv4='VALID';Gateway='PRESENT';Dns='PASS';Tcp='PASS';BoundEvidence=$true;ComplexTopology=$false}
 $scenarios=@(
  @{N='Rete operativa';D=@{};I='HEALTHY'},
  @{N='DHCP / APIPA';D=@{IPv4='APIPA';Gateway='ABSENT'};I='DHCP'},
  @{N='DNS';D=@{Dns='FAIL'};I='DNS'},
  @{N='Gateway assente';D=@{Gateway='ABSENT'};I='GATEWAY'},
  @{N='Internet non confermato';D=@{Tcp='FAIL'};I='INTERNET'},
  @{N='Nessuna scheda';D=@{Adapters='NONE'};I='NO_ADAPTER'},
  @{N='IP statico incompleto';D=@{Mode='STATIC';Gateway='ABSENT'};I='STATIC_CONFIG'}
 )
 $failed=0
 foreach($c in $scenarios){$p=$defaults.Clone();foreach($k in $c.D.Keys){$p[$k]=$c.D[$k]};$r=Get-NetworkDecision @p;if($r.Issue -ne $c.I){$failed++};Log ($c.N+': '+$r.Issue+' | proposta teorica: '+$r.ProposedAction+' | esecuzione: BLOCCATA')}
 Log ('Simulazioni: '+(7-$failed)+'/7; nessuna modifica.')
 if($failed){return 3};return 0
}
function Show-WindowsNetworkResetGuide {
 Log '=== RIPRISTINO DELLA RETE GUIDATO ==='
 Log 'Usalo come ultima risorsa per un problema di rete persistente.'
 Log 'Il ripristino di Windows reinstalla gli adattatori con le impostazioni predefinite e richiede un riavvio.'
 Log 'Prima di confermare in Windows, salva le impostazioni IP e DNS personalizzate. VPN e switch virtuali potrebbero richiedere una nuova configurazione.'
 Log 'Windows 10: Impostazioni > Rete e Internet > Stato > Ripristino della rete.'
 Log 'Windows 11: Impostazioni > Rete e Internet > Impostazioni di rete avanzate > Ripristino della rete.'
 Log 'NRA può aprire Impostazioni. La conferma del ripristino avviene in Windows.'
 $answer=[string](Read-Host 'Aprire le impostazioni di rete di Windows? [S/N]')
 if($answer.Trim() -ine 'S'){
  Log '[GUIDA_RETE] ANNULLATO. Impostazioni non aperte. Comandi di modifica: 0.'
  return 0
 }
 try {
  Start-Process -FilePath 'ms-settings:network-status' -ErrorAction Stop
 } catch {
  Log '[GUIDA_RETE] APERTURA_FALLITA. Segui il percorso manuale indicato sopra.'
  return 2
 }
 Log '[GUIDA_RETE] APERTURA_RICHIESTA. Comandi di modifica: 0.'
 return 0
}
try{
 Import-Module (Join-Path $PSScriptRoot '../Integration/PackageIntegrity.psm1') -Force -ErrorAction Stop
 $integrity=Confirm-PackageIntegrity -Root (Split-Path $PSScriptRoot -Parent)
 Import-Module (Join-Path $PSScriptRoot '../Integration/BoundedReadProvider.psm1') -Force -ErrorAction Stop
 Write-Host ('PACKAGE_INTEGRITY_OK Files='+$integrity.VerifiedFiles)
 foreach($m in @('NetworkOutput','NetworkDecision.Core','NetworkTopology.ReadOnly','NetworkEvidence.ReadOnly','NetworkAssessment','NetworkSnapshot')){Import-Module -Name (Join-Path $PSScriptRoot ($m+'.psm1')) -Force -ErrorAction Stop}
 $desktop=[Environment]::GetFolderPath('DesktopDirectory')
 if([string]::IsNullOrWhiteSpace($desktop) -or -not [IO.Directory]::Exists($desktop)){throw 'Desktop non disponibile: nessuna diagnostica avviata'}
 $path=Join-Path $desktop ('Network_Diagnostics_'+[DateTime]::Now.ToString('yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N')+'.log')
 $w=New-NetworkLog $path
 Log 'NETWORK REPAIR ASSISTANT - NUCLEO AUTONOMO DIAGNOSTICO 0.6.0-dev33'
 Log 'Log UTF-8 BOM; nessuna elevazione; nessuna modifica alla rete.'
 Log ('Rapporto: '+$path)
 if($Mode -eq 'EncodingTest'){Log 'Modalità, velocità, connettività, perché, può, Sì, è già così.';Log 'Test metacaratteri: A!B & C (rete) 100% = valore; € Ω 中文';Log 'Verifica visiva: nessun simbolo dovrebbe essere sostituito.'}
 elseif($Mode -eq 'Diagnosis'){$rc=Diagnosis}
 elseif($Mode -eq 'Simulation'){$rc=Simulate}
 else{
  while($true){
   Log '';Log '[1] Diagnostica reale e decisione conservativa';Log '[2] Simulazione dei sette scenari';Log '[3] Test caratteri';Log '[4] Perché le riparazioni sono bloccate';Log '[5] Esporta fotografia JSON della rete';Log '[6] Acquisisci profilo configurazione e verifica candidato DHCP';Log '[7] Stato delle riparazioni';Log '[8] Ripristino della rete guidato';Log '[0] Esci'
   $choice=Read-Host 'Scelta'
   if($null -eq $choice -or $choice -ceq '0'){break}
   switch -CaseSensitive ($choice){
    '1' {$x=Diagnosis;if($x -gt $rc){$rc=$x}}
    '2' {$x=Simulate;if($x -gt $rc){$rc=$x}}
    '3' {Log 'Modalità, velocità, connettività, perché, può, Sì, è già così.';Log 'A!B & C (rete) 100% = valore; € Ω 中文'}
    '4' {Log 'BLOCCATO: il nucleo autonomo non include ancora esecutori operativi verificati.';Log 'Menu [7]: stato delle riparazioni. Nessuna modifica alla rete.';if($rc -lt 4){$rc=4}}
    '5' {Log 'Acquisizione fotografia diagnostica in corso...';$snapshot=Inventory;$destination=Join-Path $desktop ('Network_Snapshot_'+[guid]::NewGuid().ToString('N')+'.json');$record=New-NetworkSnapshot -Report $snapshot -Path $destination;Log ('Fotografia: '+$record.Path);Log ('SHA-256: '+$record.Sha256);Log 'Fotografia diagnostica, non backup ripristinabile. Nessuna modifica alla rete.';if($record.InventoryStatus -ne 'COLLECTED' -and $rc -lt 2){$rc=2}}
    '6' {
     $collector=Join-Path $PSScriptRoot '../Integration/Collect-NetworkConfigurationEvidence.ps1'
     $ps=Join-Path $PSHOME 'powershell.exe'
     & $ps -NoProfile -ExecutionPolicy Bypass -File $collector
     $x=$LASTEXITCODE;Log ('Collector configurazione RC='+$x);if($x -ne 0 -and $rc -lt 2){$rc=2}
    }
    '7' {Log 'DNS e DHCP: sola osservazione; esecuzione privilegiata bloccata in dev33.';Log 'Winsock e TCP/IP: acquisizioni native di sola lettura tramite Tests/Run-WindowsReadOnlyChecks.ps1. Reset non autorizzati.';Log 'Questo menu non contiene azioni mutative e non autorizza riparazioni.'}
    '8' {$x=Show-WindowsNetworkResetGuide;if($x -gt $rc){$rc=$x}}
    default {Log 'Scelta non valida. Nessun intervento.'}
   }
  }
 }
 Log ('Codice uscita: '+$rc)
}catch{$rc=10;Write-Host ('ERRORE: '+$_.Exception.Message);if($null -ne $w){try{Log ('ERRORE: '+$_.Exception.Message)}catch{Write-Host 'Scrittura log non riuscita.'}}}
finally{if($null -ne $w){try{$w.Dispose()}catch{$rc=10;Write-Host 'Chiusura log non riuscita.'}}}
exit $rc
