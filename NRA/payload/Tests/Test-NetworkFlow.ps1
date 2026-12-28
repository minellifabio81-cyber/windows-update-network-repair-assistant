# Execute the actual diagnostic/simulation function bodies, mocking only native IO.
$ErrorActionPreference='Stop'
foreach($m in @('NetworkDecision.Core','NetworkTopology.ReadOnly','NetworkEvidence.ReadOnly','NetworkAssessment')){Import-Module (Join-Path $PSScriptRoot ('../Network/'+$m+'.psm1')) -Force}
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../Network/NetworkRepair_ReadOnly.ps1'),[ref]$null,[ref]$null)
foreach($name in @('Diagnosis','Simulate')){
 $fn=@($ast.FindAll({param($a)$a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $name},$true))
 if($fn.Count -ne 1){throw 'Missing function in production script'}
 Set-Item -Path ('Function:'+ $name) -Value ([scriptblock]::Create($fn[0].Body.Extent.Text.Trim().Substring(1,$fn[0].Body.Extent.Text.Trim().Length-2)))
}
$raw=Get-Content (Join-Path $PSScriptRoot 'fixture.json') -Raw
function Log([AllowEmptyString()][string]$s,[switch]$Quiet){$script:lines+=@($s);if(-not $Quiet){$script:console+=@($s)}}
function Inventory{
 $script:inv++
 $r=ConvertFrom-Json $raw
 if($script:scenario -eq 'changed' -and $script:inv -eq 2){(($r.Sections|Where-Object Name -eq Adapters).Rows|Where-Object InterfaceIndex -eq 14).InterfaceGuid='{99e01c3b-81e9-4576-af47-ac44959f26aa}'}
 if($script:scenario -eq 'inventory_failed'){$r.InventoryStatus='INCOMPLETE'}
 if($script:scenario -eq 'ambiguous'){(($r.Sections|Where-Object Name -eq IPv4Interfaces).Rows|Where-Object InterfaceIndex -eq 10).ConnectionState=1}
 return $r
}
function Invoke-ReadJob([scriptblock]$Block,[object[]]$Arguments,[int]$Timeout){
 $script:jobs++
 if($Arguments.Count -eq 1){
  $target=$Arguments[0]
  if($script:scenario -eq 'timeout' -and $target -eq '1.1.1.1'){throw 'mock timeout'}
  $alias=if($script:scenario -eq 'wrong_path'){'Other'}else{'Wi-Fi'}
  return [pscustomobject]@{RemoteAddress=$target;Port=443;InterfaceAlias=$alias;SourceAddress='192.0.2.3';TcpTestSucceeded=($script:scenario -ne 'failed_tcp')}
 }
 if($script:scenario -eq 'dns_failed'){throw 'mock DNS failure'}
 return [pscustomobject]@{Query='www.microsoft.com';Type='A';DnsOnly=$true;NoHostsFile=$true;Answers=@('23.60.190.99')}
}
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
foreach($case in @('healthy','changed','wrong_path','failed_tcp','timeout','dns_failed','inventory_failed','ambiguous')){
 $script:scenario=$case;$script:lines=@();$script:console=@();$script:inv=0;$script:jobs=0
 $rc=Diagnosis
 Check ($case+'_rc') $rc $(if($case -eq 'healthy'){0}else{2})
 if($case -in @('inventory_failed','ambiguous')){Check ($case+'_no_probes') $script:jobs 0}else{
  Check ($case+'_two_inventories') $script:inv 2
  Check ($case+'_3_probes') $script:jobs 3
  Check ($case+'_no_repair') (@($script:lines | Where-Object {$_ -eq 'Riparazioni autorizzate: NO. Comandi di modifica: 0.'}).Count) 1
 }
 Check ($case+'_no_json_on_console') (@($script:console|Where-Object {$_ -match '^(Inventario( finale)? JSON|TCP: \{|DNS di sistema: \{)'}).Count) 0
 Check ($case+'_initial_json_in_log') (@($script:lines|Where-Object {$_ -like 'Inventario JSON: *'}).Count) 1
 if($case -notin @('inventory_failed','ambiguous')){
  Check ($case+'_final_json_in_log') (@($script:lines|Where-Object {$_ -like 'Inventario finale JSON: *'}).Count) 1
  Check ($case+'_eight_stages') (@($script:console|Where-Object {$_ -match '^\[[1-8]/8\]'}).Count) 8
 }
 Check ($case+'_observed_ok') ([bool](@($script:lines | Where-Object {$_ -like 'Esito: OBSERVED_OK*'}).Count)) ($case -eq 'healthy')
}
$script:lines=@();Check simulation_rc (Simulate) 0;Check simulation_count (@($script:lines|Where-Object {$_ -like '*esecuzione: BLOCCATA'}).Count) 7;Check simulation_footer (@($script:lines|Where-Object {$_ -eq 'Simulazioni: 7/7; nessuna modifica.'}).Count) 1
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
