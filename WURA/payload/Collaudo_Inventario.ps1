param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop'
$s=[IO.File]::ReadAllText($Bat,[Text.Encoding]::ASCII);$a="`r`n:WURA_CACHE_PAYLOAD`r`n";$b="`r`n:WURA_CACHE_PAYLOAD_END`r`n";$i=$s.IndexOf($a);$j=$s.IndexOf($b);if($i -lt 0 -or $j -le $i){throw 'payload missing'}
$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($s.Substring($i+$a.Length,$j-$i-$a.Length+2),[ref]$t,[ref]$e);if($e.Count){throw 'syntax'}
foreach($n in 'Assert-Token','Invoke-ProductionAction'){$f=@($ast.EndBlock.Statements|Where-Object{$_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $n});if($f.Count -ne 1){throw $n};. ([ScriptBlock]::Create($f[0].Extent.Text))}
function Initialize-ProductionContext {}
function Get-UniqueCandidates($Tag){$script:called+= $Tag;if($script:mode -eq 'ERROR' -and $Tag -eq 'CR'){throw 'fixture error'};if($Tag -eq 'SD' -and $script:mode -in 'SD','BOTH','ERROR'){[pscustomobject]@{Tag='SD';Kind='CACHE';Stamp='20261207_211238_30459';Session='1_2_3_4'}};if($Tag -eq 'CR' -and $script:mode -eq 'BOTH'){[pscustomobject]@{Tag='CR';Kind='PRESERVED';Stamp='20261207_211239_30459';Session='1_2_3_4'}}}
$script:pass=0
function Case($name,$mode,$tag,$count,$calls){$script:mode=$mode;$script:called=@();$o=@(Invoke-ProductionAction LIST $tag '' 6>&1);$lines=@($o|ForEach-Object{[string]$_});if($o[-1] -ne 0 -or @($lines|Where-Object{$_ -like 'Backup con identita verificata:*'}).Count -ne 1 -or $lines[-2] -cne "Backup con identita verificata: $count" -or @($lines|Where-Object{$_ -like 'VERIFIED_IDENTITY |*'}).Count -ne $count -or ($script:called -join ',') -cne $calls){throw "FAIL $name $lines"};$script:pass++;"PASS $name"}
Case ALL_EMPTY EMPTY ALL 0 'SD,CR'
Case ALL_SD SD ALL 1 'SD,CR'
Case ALL_BOTH BOTH ALL 2 'SD,CR'
Case SINGLE_SD BOTH SD 1 SD
Case SINGLE_CR BOTH CR 1 CR
foreach($invalid in 'XALL','ALLX','ALL|SD','all',''){$script:called=@();$ok=$false;try{$null=Invoke-ProductionAction LIST $invalid ''}catch{$ok=$true};if(-not $ok -or $script:called.Count){throw "invalid tag accepted: $invalid"};$script:pass++;"PASS INVALID_TAG [$invalid]"}
foreach($action in 'SELECT','SWAP','RENAME','COMPENSATE'){$script:called=@();$ok=$false;try{$null=Invoke-ProductionAction $action ALL ''}catch{$ok=$true};if(-not $ok -or $script:called.Count){throw "ALL accepted for $action"};$script:pass++;"PASS ALL_FORBIDDEN_$action"}
$script:mode='ERROR';$o=@();$ok=$false;try{$o=@(Invoke-ProductionAction LIST ALL '' 6>&1)}catch{$ok=$true};if(-not $ok -or ($o -join '`n') -match 'Backup con identita verificata:'){throw 'partial total reported'};$script:pass++;'PASS SECOND_SCOPE_ERROR_NO_TOTAL'
"TOTAL=$script:pass PASS=$script:pass FAIL=0"
