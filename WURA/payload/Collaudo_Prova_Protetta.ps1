# Cross-platform tests of the exact verifier. Never invokes the actual BAT or Windows services.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Verifica_Prova_Protetta.ps1')
$script:realAssert=(Get-Command Assert-EvidenceObject).ScriptBlock
$script:reports=@('PASS PROTECTED_DIRECTORY_ACL','PASS PROTECTED_RECORD_ACL','PASS PROTECTED_DURABLE_APPEND','PASS PROTECTED_NO_OVERWRITE','PASS PROTECTED_PREFIX_REJECT','PASS PROTECTED_WRONG_KIND_REJECT','PASS PROTECTED_CACHE_ROOT_ACL','PROTECTED_TEST_TOTAL=7 PASS=7 FAIL=0')
$script:journals=@('OPEN','MENU_BUSY','MENU_IDLE','CLOSE' | ForEach-Object {'2026-12-08T17:00:00Z SESSION '+$_+' Stamp= InitialBITS=UNKNOWN InitialWU=UNKNOWN InitialCrypt=UNKNOWN CacheBITS=UNKNOWN CacheWU=UNKNOWN'})
function Get-ProtectedEvidenceRoot { $script:root }
function Assert-EvidenceObject([string]$Path,[bool]$Directory) {
    # Model the ACL boundary; real fixture paths and object types are still checked.
    $a=[IO.File]::GetAttributes($Path)
    if(($a -band [IO.FileAttributes]::ReparsePoint) -or ([bool]($a -band [IO.FileAttributes]::Directory) -ne $Directory) -or ($script:case -eq 'BAD_ACL' -and $Path.EndsWith('ProtectedSelfTest.txt'))){throw 'Fixture untrusted evidence object'}
}
function New-FixtureSession([string]$Name,[string[]]$ReportRows,[string[]]$JournalRows){
    $l=Join-Path (Join-Path $script:root $Name) 'Logs';[void][IO.Directory]::CreateDirectory($l)
    if($null -ne $ReportRows -and $ReportRows.Count){[IO.File]::WriteAllLines((Join-Path $l 'ProtectedSelfTest.txt'),$ReportRows)}
    if($null -ne $JournalRows -and $JournalRows.Count){[IO.File]::WriteAllLines((Join-Path $l 'MutationJournal.txt'),$JournalRows)}
}
function Invoke-ProtectedBat([string]$Bat){
    $script:calls++
    if($script:case -eq 'NONZERO'){return 2}
    if($script:case -eq 'STALE'){return 0}
    $r=$script:reports;$j=$script:journals
    switch($script:case){
        'MISSING_REPORT' {$r=@()}
        'DUPLICATE' {$r=@($r[0])+$r}
        'WRONG_TOTAL' {$r=@($r[0..6])+@('PROTECTED_TEST_TOTAL=7 PASS=6 FAIL=1')}
        'MISSING_JOURNAL' {$j=@()}
        'BUSY' {$j=$j[0..1]}
        'TAMPER' {[IO.File]::AppendAllText($Bat,'tamper')}
    }
    New-FixtureSession 'Session_2_3_4_5' $r $j
    if($script:case -eq 'MULTIPLE'){New-FixtureSession 'Session_3_4_5_6' $r $j}
    if($script:case -eq 'LOCK_LEFT'){[IO.File]::WriteAllText((Join-Path $script:root 'Active.session'),'2_3_4_5')}
    return 0
}
function Check-Proof([string]$Name,[bool]$Want,[int]$ExpectedCalls=1){
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('WURA_ProofFixture_'+[Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($tmp)
    try{
        $script:root=Join-Path $tmp 'Protected';[void][IO.Directory]::CreateDirectory($script:root)
        $bat=Join-Path $tmp 'Fake.bat';[IO.File]::WriteAllText($bat,'fixture only')
        $hash=(Get-FileHash -LiteralPath $bat).Hash.ToLowerInvariant()
        $script:case=$Name;$script:calls=0
        New-FixtureSession 'Session_1_2_3_4' $script:reports $script:journals
        if($Name -eq 'LOCK_BEFORE'){[IO.File]::WriteAllText((Join-Path $script:root 'Active.session'),'1_2_3_4')}
        if($Name -eq 'BAD_HASH'){$hash='0'*64}
        $ok=$true;try{Invoke-ProtectedEvidence $bat $hash}catch{$ok=$false;$reason=$_.Exception.Message}
        if($ok -ne $Want -or $script:calls -ne $ExpectedCalls){throw "FAIL $Name actual=$ok calls=$script:calls reason=$reason"}
        Write-Host "PASS $Name"
    }finally{Remove-Item -LiteralPath $tmp -Recurse -Force}
}
Check-Proof GOOD $true
Check-Proof NONZERO $false
Check-Proof STALE $false
Check-Proof MISSING_REPORT $false
Check-Proof DUPLICATE $false
Check-Proof WRONG_TOTAL $false
Check-Proof MISSING_JOURNAL $false
Check-Proof BUSY $false
Check-Proof MULTIPLE $false
Check-Proof LOCK_LEFT $false
Check-Proof BAD_ACL $false
Check-Proof TAMPER $false
Check-Proof LOCK_BEFORE $false 0
Check-Proof BAD_HASH $false 0
Write-Host 'TOTAL=14 PASS=14 FAIL=0'
