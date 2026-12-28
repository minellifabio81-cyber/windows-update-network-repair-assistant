$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Integration/PendingRenameStatus.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;Write-Host "PASS $n"}else{$script:f++;Write-Host "FAIL $n expected=$e actual=$a"}}
$n='PendingFileRenameOperations'
$r=Get-PendingRenameValueStatus $n $false $null $null;Check absent $r.Status CLEAR;Check absent_clear $r.Clear $true
$r=Get-PendingRenameValueStatus $n $true MultiString ([string[]]@());Check empty $r.Status CLEAR;Check empty_pairs $r.Pairs 0
$r=Get-PendingRenameValueStatus $n $true MultiString ([string[]]@('',''));Check empty_values $r.Status CLEAR
$values=[string[]]@(foreach($i in 1..23){'source'+$i;''});$r=Get-PendingRenameValueStatus $n $true MultiString $values;Check pending $r.Status PENDING;Check pending_entries $r.Entries 46;Check pending_pairs $r.Pairs 23;Check pending_nonempty $r.NonEmpty 23;Check pending_clear $r.Clear $false
$r=Get-PendingRenameValueStatus 'PendingFileRenameOperations2' $true MultiString ([string[]]@('source','dest'));Check second $r.Status PENDING;Check move_pairs $r.Pairs 1
$r=Get-PendingRenameValueStatus $n $true MultiString ([string[]]@('source'));Check odd $r.Status PENDING;Check odd_pairs ($null -eq $r.Pairs) $true
$r=Get-PendingRenameValueStatus $n $true MultiString ([string[]]@('','dest'));Check empty_source $r.Status PENDING;Check empty_source_pairs ($null -eq $r.Pairs) $true
foreach($case in @(@{n='wrong_kind';name=$n;p=$true;k='String';v='source'},@{n='unreadable';name=$n;p=$true;k='MultiString';v=$null},@{n='scalar';name=$n;p=$true;k='MultiString';v='source'},@{n='false_string';name=$n;p='false';k=$null;v=$null},@{n='absent_inconsistent';name=$n;p=$false;k='MultiString';v=[string[]]@('source','')},@{n='wrong_name';name='Other';p=$false;k=$null;v=$null})){
 $r=Get-PendingRenameValueStatus $case.name $case.p $case.k $case.v;Check $case.n $r.Status UNKNOWN;Check ($case.n+'_clear') $r.Clear $false
}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
