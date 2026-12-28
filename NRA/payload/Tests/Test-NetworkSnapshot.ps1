$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkSnapshot.psm1') -Force
$raw=Get-Content (Join-Path $PSScriptRoot 'fixture.json') -Raw
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
function Reject($name,$report,$path){$bad=$false;try{[void](New-NetworkSnapshot -Report $report -Path $path)}catch{$bad=$true};Check $name $bad $true}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('NetworkSnapshotTest_'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try{
 $r=ConvertFrom-Json $raw;$r.Sections[0].Rows[0].Caption='Rete è Ω 中文 !&%'
 $path=Join-Path $dir 'rete_è.json';$out=New-NetworkSnapshot -Report $r -Path $path
 Check exists ([IO.File]::Exists($path)) $true
 Check digest $out.Sha256 ((Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant())
 Check status $out.InventoryStatus COLLECTED
 Check no_restore $out.Restorable $false
 Check no_repair $out.RepairAuthorized $false
 $bytes=[IO.File]::ReadAllBytes($path)
 Check bom ([BitConverter]::ToString($bytes,0,3)) 'EF-BB-BF'
 $enc=New-Object Text.UTF8Encoding($false,$true);$text=$enc.GetString($bytes,3,$bytes.Length-3)
 Check crlf_only ([regex]::IsMatch($text,'(?<!\r)\n|\r(?!\n)')) $false
 $doc=ConvertFrom-Json $text
 Check schema $doc.Schema 'network-diagnostic-snapshot/1'
 Check unicode $doc.Inventory.Sections[0].Rows[0].Caption 'Rete è Ω 中文 !&%'
 Check data_restorable $doc.Restorable $false
 Check data_repair $doc.RepairAuthorized $false
 Check sections (@($doc.Inventory.Sections).Count) 8
 Reject no_overwrite $r $path
 Check unchanged ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path))) ([Convert]::ToBase64String($bytes))
 foreach($bad in @('RepairAuthorized','MutationCommands','ProbeVersion','InventoryStatus')){
  $r=ConvertFrom-Json $raw
  switch($bad){'RepairAuthorized'{$r.RepairAuthorized=$true};'MutationCommands'{$r.MutationCommands=1};'ProbeVersion'{$r.ProbeVersion='unknown'};'InventoryStatus'{$r.InventoryStatus='unknown'}}
  $q=Join-Path $dir ($bad+'.json');Reject ('invalid_'+$bad) $r $q;Check ('not_created_'+$bad) ([IO.File]::Exists($q)) $false
 }
 $r=ConvertFrom-Json $raw;$r.InventoryStatus='INCOMPLETE';$q=Join-Path $dir 'incomplete.json';$v=New-NetworkSnapshot -Report $r -Path $q
 Check incomplete_preserved $v.InventoryStatus INCOMPLETE
 Check incomplete_nonrestorable $v.Restorable $false
 Reject invalid_path $r (Join-Path $dir 'missing/rete.json')
}finally{[IO.Directory]::Delete($dir,$true)}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
