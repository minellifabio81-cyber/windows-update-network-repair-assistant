# Cross-platform regression tests of the exact production gate, with UAC mocked.
param([string]$Cert=(Join-Path (Split-Path $PSScriptRoot -Parent) 'Collaudo_Certificazione.ps1'))
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($Cert,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors | Out-String)}
$helper=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-SuiteSummary'},$true)
if(!$helper){throw 'Missing summary function'}
. ([scriptblock]::Create($helper.Extent.Text))
$builder=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'New-ProtectedEvidenceArguments'},$true)
if(!$builder){throw 'Missing elevated command builder'}
. ([scriptblock]::Create($builder.Extent.Text))
$source=$ast.Extent.Text
$gate=[regex]::Match($source,'(?ms)^    \$protectedPassed=0;.*?(?=^    Log "`n=== RIEPILOGO ===")')
$final=[regex]::Match($source,'(?m)^    \$overall=if\(.*$')
if(!$gate.Success -or !$final.Success){throw 'Missing real gate'}
$gateCode=[scriptblock]::Create($gate.Value+"`n"+$final.Value)
$counts=74,15,7,46,60,14,15,6,32,13,5,14,14
function Results { foreach($n in $counts){[pscustomobject]@{Expected=[int]$n;Passed=[int]$n;Status='PASS'}} }
$base=Split-Path $Cert -Parent
$bat=Join-Path $base 'WURA_Standalone_RC15.bat'
$expected=@{'WURA_Standalone_RC15.bat'=(Get-FileHash $bat).Hash.ToLowerInvariant()}
$originalHash=$expected['WURA_Standalone_RC15.bat'];$ps='mock-ps';$protectedExpected=7
$expected['Verifica_Prova_Protetta.ps1']=(Get-FileHash (Join-Path $base 'Verifica_Prova_Protetta.ps1')).Hash.ToLowerInvariant()
function Log([string]$message){}
function Start-Process {param($FilePath,$ArgumentList,$WorkingDirectory,$Verb,[switch]$PassThru,[switch]$Wait)
    $script:uacCalls++
    if($FilePath -cne 'mock-ps' -or $Verb -cne 'RunAs' -or -not $PassThru -or -not $Wait -or $ArgumentList -notmatch '-EncodedCommand ([A-Za-z0-9+/=]+)$'){throw 'Invalid UAC launcher'}
    $decoded=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1]))
    $t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($decoded,[ref]$t,[ref]$e)
    if($e.Count -or $decoded -notmatch 'Invoke-ProtectedEvidence' -or $decoded -notmatch 'exit 73'){throw 'Invalid elevated code'}
    if($script:cancel){throw 'mock UAC cancelled'}
    $p=[pscustomobject]@{ExitCode=$script:mockRC};$p | Add-Member ScriptMethod Dispose {};return $p
}
function Check([string]$name,[object[]]$results,[int]$rc,[bool]$cancelled,[bool]$tamper,[string]$want,[int]$calls,[int]$totalExpected){
    $script:uacCalls=0;$script:mockRC=$rc;$script:cancel=$cancelled
    $expected['WURA_Standalone_RC15.bat']=if($tamper){'0'*64}else{$originalHash}
    $summary=Get-SuiteSummary $results
    . $gateCode
    if($overall -cne $want -or $script:uacCalls -ne $calls -or ($summary.Expected+$protectedExpected) -ne $totalExpected){throw "FAIL $name overall=$overall UAC=$script:uacCalls"}
    if($want -ceq 'PASS' -and $summary.Passed+$protectedPassed -ne $totalExpected){throw "FAIL $name totals"}
    Write-Output "PASS $name"
}
Check ALL_315_PLUS_7 @(Results) 73 $false $false PASS 1 322
$r=@(Results);$r[8].Passed=0;$r[8].Status='FAIL_OR_INCOMPLETE';Check INCOMPLETE_BLOCKS_UAC $r 0 $false $false FAIL_OR_INCOMPLETE 0 322
$r=@(Results);$r[8].Status='ERROR';Check STATUS_FAIL_EVEN_WITH_FULL_COUNT $r 0 $false $false FAIL_OR_INCOMPLETE 0 322
Check FALSE_ZERO_REJECTED @(Results) 0 $false $false FAIL_OR_INCOMPLETE 1 322
Check UAC_NONZERO @(Results) 74 $false $false FAIL_OR_INCOMPLETE 1 322
Check UAC_CANCELLED @(Results) 0 $true $false FAIL_OR_INCOMPLETE 1 322
Check BAT_HASH_MISMATCH @(Results) 0 $false $true FAIL_OR_INCOMPLETE 0 322
$r=@(Results);$r[8].Expected=33;$r[8].Passed=33;Check FUTURE_TOTAL_DYNAMIC $r 73 $false $false PASS 1 323
$r=@(Results);$r[8].Passed=33;$rejected=$false;try {Get-SuiteSummary $r | Out-Null} catch {$rejected=$true};if(!$rejected){throw 'FAIL invalid count'};Write-Output 'PASS INVALID_COUNT_REJECTED'
$r=@(Results);$r[8]=$null;$rejected=$false;try {Get-SuiteSummary $r | Out-Null} catch {$rejected=$true};if(!$rejected){throw 'FAIL missing descriptor'};Write-Output 'PASS MISSING_DESCRIPTOR_REJECTED'
# Launch the exact encoded bootstrap in a real local PowerShell child, without UAC.
# Only a temporary fake verifier is loaded; no Windows/production actions can run.
$exec=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('WURA_ElevatedBootstrap_'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
try{
    $fakeBat=Join-Path $fixture 'Fake.bat';[IO.File]::WriteAllText($fakeBat,'fixture only')
    $fakeProof=Join-Path $fixture 'Verifica_Prova_Protetta.ps1'
    $fakeHash=(Get-FileHash -LiteralPath $fakeBat).Hash.ToLowerInvariant()
    function Check-Bootstrap([string]$Name,[string]$Source,[bool]$Tamper,[int]$ExpectedRC){
        [IO.File]::WriteAllText($fakeProof,$Source,[Text.UTF8Encoding]::new($false))
        $hash=(Get-FileHash -LiteralPath $fakeProof).Hash.ToLowerInvariant()
        $arg=New-ProtectedEvidenceArguments $fakeBat $hash $fakeHash
        if($Tamper){[IO.File]::AppendAllText($fakeProof,"`n# changed")}
        $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exec;$si.Arguments=$arg;$si.UseShellExecute=$false;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
        $p=[Diagnostics.Process]::Start($si)
        try{$o=$p.StandardOutput.ReadToEndAsync();$e=$p.StandardError.ReadToEndAsync();if(!$p.WaitForExit(30000)){$p.Kill();throw 'Bootstrap test timeout'};$p.WaitForExit();if($p.ExitCode -ne $ExpectedRC){throw "FAIL $Name RC=$($p.ExitCode) $($o.Result) $($e.Result)"}}finally{$p.Dispose()}
        Write-Output "PASS $Name"
    }
    $good='function Invoke-ProtectedEvidence([string]$Bat,[string]$ExpectedHash){if((Get-FileHash -LiteralPath $Bat).Hash.ToLowerInvariant() -cne $ExpectedHash){throw "Fake BAT mismatch"}}'
    Check-Bootstrap BOOTSTRAP_REAL_CHILD_73 $good $false 73
    Check-Bootstrap BOOTSTRAP_HASH_CHANGED $good $true 74
    Check-Bootstrap BOOTSTRAP_PROOF_ERROR 'function Invoke-ProtectedEvidence { throw "fixture failure" }' $false 74
}finally{Remove-Item -LiteralPath $fixture -Recurse -Force}
Write-Output 'TOTAL=13 PASS=13 FAIL=0' 
