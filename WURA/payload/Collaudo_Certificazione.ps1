# Windows PowerShell 5.1, non-elevated. Test-only runner.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not [Environment]::Is64BitOperatingSystem -or [Environment]::OSVersion.Version.Build -ne 19045) { throw 'Prevalidazione riservata alla VM Windows 10 x64 build 19045.' }
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -lt 1) { throw 'Usare Windows PowerShell 5.1.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Usare PowerShell nativo a 64 bit.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'NON avviare come amministratore.' }
$base = [IO.Path]::GetFullPath($PSScriptRoot)
if ($base.StartsWith('\\')) { throw 'Estrarre il pacchetto in una cartella locale della VM.' }
$parent = Get-Item -LiteralPath $base -Force
while ($null -ne $parent) {
    if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Percorso reindirizzato: estrarre in una cartella locale.' }
    $parent = $parent.Parent
}
$report = Join-Path $base ('WURA_RC15_2_Report_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+[Guid]::NewGuid().ToString('N').Substring(0,8)+'.txt')
$enc = [Text.UTF8Encoding]::new($true)
$stream = [IO.File]::Open($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
$writer = [IO.StreamWriter]::new($stream,$enc)
$writer.AutoFlush = $true
function Log([string]$message) { $writer.WriteLine($message); Write-Host $message }
$expected = @{
    'WURA_Standalone_RC15.bat' = '6aff84e9c40b77b53bad7f64ca70b20ef732b3f7796a4640682b582d052a97a3'
    'Collaudo_fixture_Windows_RC15.ps1' = 'bcc100bd10ce0bfad1609a48dadaa1777a1167b0293b62556d6d62735797d08f'
    'Collaudo_guardie_RC15_dev2_1.ps1' = 'e497161c95ccd350e48230a849f231e1e631df5b209770a1455c9285aa33bec6'
    'Collaudo_parser_SFC_RC15.ps1' = 'f820898e65a123327a5cef22a9633fb77f4e5b21cc17457931527d637fa27d3f'
    'Collaudo_Transazioni.ps1' = '06efb504cb3861a7bf60e807cc597077726d43c545a4f73a25591c1884e9bcb0'
    'Collaudo_Guardia_Produzione.ps1' = '2afc5aa201047cb6fcda64721469f58db4d7ded985400891f30078f97e5a245d'
    'Collaudo_Inventario.ps1' = '9ec1b080f820b150e7fff258a75288a876a42cd9d9b118c5c9e7aa0cdcaa72a9'
    'Collaudo_Interruzioni.ps1' = '9f78b305f8a5bca3ba9e62a8601336ee0e41b3bf02daac84d8cdbfa1617258ab'
    'Diagnostica_CryptSvc.ps1' = 'e7b7271102f275b76fe02b4169cf7955086cd53d03386843e3a9318eca26ad11'
    'fixture_sfc_repaired.txt' = 'e1ee244b1baee88aac0841b2e4f2b121d166114cb83363911e12d86ce499b75d'
    'fixture_sfc_clean.txt' = 'ff8230cbd6a9c0101d59472dedab73ad4135bde3b82d81c05350ee4fd9b134a1'
    'Collaudo_SingleProcess.ps1' = '6b46c4ac944326847a373a2f0394c1542f9a1fc12fab102a7e6bd1d80eaf59c1'
    'Collaudo_Guardia_SCM.ps1' = '119b94dc16dfa717ff650210311fe945c092aedade2fe71e6dc31a17ffaacdfb'
    'Collaudo_CacheAcl.ps1' = '5d0b8de62df2543985fbad83051a96424ae40f8e9cd6ca559c7b7b0a7508a291'
    'Verifica_Prova_Protetta.ps1' = '5ad43ecd11b90008e88d540881406f1026ee0f3ebcddc86906b635aa8b46a096'
    'Collaudo_Prova_Protetta.ps1' = '2b007627c85d88b662ff51baf7229deb331590a80fcc0cdf2785de0d2b0d826f'
    'Collaudo_SCM_ReadOnly.ps1' = '92d72d9f65fd2315ec2418715bfd89e361c813d4f1c37743c6274cd3fc7d89d4'
}
function Invoke-Check([string]$Name,[string]$Exe,[string]$Arguments,[int]$ExpectedCount,[string]$Kind,[int]$TimeoutMs) {
    Log ("`n=== $Name | $ExpectedCount casi attesi ===")
    $proc = $null
    try {
        $si = [Diagnostics.ProcessStartInfo]::new()
        $si.FileName = $Exe; $si.Arguments = $Arguments; $si.WorkingDirectory = $base
        $si.UseShellExecute = $false; $si.CreateNoWindow = $true
        $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true
        $proc = [Diagnostics.Process]::new(); $proc.StartInfo = $si
        if (-not $proc.Start()) { throw 'Avvio processo fallito' }
        $stdout = $proc.StandardOutput.ReadToEndAsync(); $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            # Termina esclusivamente il processo figlio di test, mai servizi Windows.
            if (-not $proc.HasExited) { $proc.Kill() }
            Log 'SUITE_RESULT=TIMEOUT; nessun PASS attribuito alla suite.'
            return [pscustomobject]@{Name=$Name;Status='TIMEOUT';Passed=0;Expected=$ExpectedCount}
        }
        $proc.WaitForExit()
        $o = $stdout.GetAwaiter().GetResult(); $e = $stderr.GetAwaiter().GetResult(); $rc = $proc.ExitCode
        Log $o
        if ($e.Trim().Length -gt 0) { Log ('STDERR: '+$e) }
        $rows = @($o -split '\r?\n')
        $passed = 0; $valid = $false
        switch ($Kind) {
            'BAT' {
                $passed = @($rows | Where-Object { $_ -match '^\[PASS\] ' }).Count
                $valid = @($rows | Where-Object { $_ -ceq "TOTAL=$ExpectedCount PASS=$ExpectedCount FAIL=0" }).Count -eq 1
            }
            'SFC' {
                $passed = @($rows | Where-Object { $_ -match '^PASS (?!syntax )' }).Count
                $valid = (@($rows | Where-Object { $_ -match '^PASS syntax ' }).Count -eq 1) -and (@($rows | Where-Object { $_ -ceq "TOTAL=$ExpectedCount PASS=$ExpectedCount FAIL=0" }).Count -eq 1)
            }
            'GUARD' {
                $passed = @($rows | Where-Object { $_ -match '^PASS ' }).Count
                $valid = @($rows | Where-Object { $_ -ceq "TOTAL=$ExpectedCount PASS=$ExpectedCount FAIL=0" }).Count -eq 1
            }
            'CLEAN' {
                $passed = @($rows | Where-Object { $_ -match '^PASS ' }).Count
                $valid = @($rows | Where-Object { $_ -like 'Fixture e risultati consultabili in *' }).Count -eq 1
            }
        }
        $passRows = @($rows | Where-Object { if($Kind -eq 'BAT'){$_ -match '^\[PASS\] '}elseif($Kind -eq 'SFC'){$_ -match '^PASS (?!syntax )'}else{$_ -match '^PASS '} })
        $unique = @($passRows | Sort-Object -Unique).Count
        $failRows = @($rows | Where-Object {$_ -match '^(\[FAIL\]|FAIL) '}).Count
        $ok = ($rc -eq 0 -and $valid -and $passed -eq $ExpectedCount -and $unique -eq $ExpectedCount -and $failRows -eq 0 -and $e.Trim().Length -eq 0)
        $status = if ($ok) { 'PASS' } else { 'FAIL_OR_INCOMPLETE' }
        Log "SUITE_RESULT=$status RC=$rc PASS_LINES=$passed EXPECTED=$ExpectedCount"
        return [pscustomobject]@{Name=$Name;Status=$status;Passed=$(if($ok){$passed}else{0});Expected=$ExpectedCount}
    } catch {
        Log ('SUITE_ERROR='+$_.Exception.Message)
        return [pscustomobject]@{Name=$Name;Status='ERROR';Passed=0;Expected=$ExpectedCount}
    } finally { if ($null -ne $proc) { $proc.Dispose() } }
}
# Aggregate the actual suite descriptors; never hardcode the previous release total.
function Get-SuiteSummary([object[]]$Results) {
    $expectedTotal=0; $passedTotal=0; $allPassed=($Results.Count -gt 0)
    foreach($r in $Results) {
        if($null -eq $r -or $r.Expected -isnot [int] -or $r.Expected -le 0) {
            throw 'Invalid or missing suite descriptor'
        }
        $expectedTotal += $r.Expected
        if($r.Passed -isnot [int] -or $r.Passed -lt 0 -or $r.Passed -gt $r.Expected) {
            throw 'Invalid suite pass count'
        }
        $passedTotal += $r.Passed
        if($r.Status -cne 'PASS' -or $r.Passed -ne $r.Expected) { $allPassed=$false }
    }
    [pscustomobject]@{Expected=$expectedTotal;Passed=$passedTotal;AllPassed=$allPassed}
}
# The short elevated bootstrap reads the verifier once, hashes those exact bytes,
# then executes the verified bytes in memory. Avoid an oversized ShellExecute command.
function New-ProtectedEvidenceArguments([string]$Bat,[string]$ProofHash,[string]$BatHash){
    if($ProofHash -cnotmatch '\A[0-9a-f]{64}\z' -or $BatHash -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Invalid elevated digest'}
    $path64=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Bat))
    $boot=('$ErrorActionPreference="Stop";try{{$b=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("{0}"));$p=[IO.Path]::Combine([IO.Path]::GetDirectoryName($b),"Verifica_Prova_Protetta.ps1");$d=[IO.File]::ReadAllBytes($p);$h=[Security.Cryptography.SHA256]::Create();try{{$a=[BitConverter]::ToString($h.ComputeHash($d)).Replace("-","").ToLowerInvariant()}}finally{{$h.Dispose()}};if($a -cne "{1}"){{throw "Proof verifier integrity"}};. ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($d)));Invoke-ProtectedEvidence $b "{2}";exit 73}}catch{{Write-Host ("PROTECTED_EVIDENCE_ERROR "+$_.Exception.Message);exit 74}}' -f $path64,$ProofHash,$BatHash)
    $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($boot))
    if($arguments.Length -gt 7500){throw 'Elevated proof command too long'}
    return $arguments
}
$exitCode = 2
try {
    Log 'WURA Standalone-RC15.2-dev6 | Prevalidazione Windows 10 x64 | ACL e prova elevata'
    Log ('Data='+[DateTime]::Now.ToString('o')+' OS='+[Environment]::OSVersion.Version+' PS='+$PSVersionTable.PSVersion+' ProcessBits='+([IntPtr]::Size*8))
    Log 'Fixture e parsing; nessuna riparazione reale, nessun reset delle cache Windows. UAC finale per il solo test area protetta.'
    foreach ($name in ($expected.Keys | Sort-Object)) {
        $path = Join-Path $base $name
        $item = Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "File non sicuro: $name" }
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -cne $expected[$name]) { throw "SHA256 errato: $name" }
        Log "HASH PASS $name $actual"
    }
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $ps = Join-Path $PSHOME 'powershell.exe'
    foreach ($exe in @($cmd,$ps,(Join-Path $env:SystemRoot 'System32\cscript.exe'))) {
        if (-not [IO.File]::Exists($exe)) { throw "Runtime assente: $exe" }
    }
    # NUL resolves the inherited final PAUSE without user input. /d disables CMD AutoRun.
    $a = Invoke-Check 'DISM/SFC e regressioni flusso legacy simulato' $cmd '/d /v:off /c WURA_Standalone_RC15.bat --test-all < nul' 74 'BAT' 1800000
    $b = Invoke-Check 'Classificatore SFC reale su fixture CBS e sintassi PS' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_parser_SFC_RC15.ps1' 15 'SFC' 300000
    $c = Invoke-Check 'Motore VBS pulizia su file temporanei di test' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_fixture_Windows_RC15.ps1' 7 'CLEAN' 300000
    $d = Invoke-Check 'Guardie temporali, servizi, PFRO e fallback (fixture)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_guardie_RC15_dev2_1.ps1' 46 'GUARD' 300000
    $e = Invoke-Check 'Transazioni integrate su fixture NTFS (ACL e SCM simulati)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Transazioni.ps1' 60 'GUARD' 600000
    $f = Invoke-Check 'Guardia operativa di produzione (fixture)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Guardia_Produzione.ps1' 14 'GUARD' 300000
    $g = Invoke-Check 'Regressioni inventario' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Inventario.ps1' 15 'GUARD' 300000
    $h = Invoke-Check 'Interruzione effettiva processi di prova (fixture NTFS)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Interruzioni.ps1' 6 'GUARD' 900000
    $i = Invoke-Check 'Nuovo orchestratore a processo unico (fixture)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_SingleProcess.ps1' 32 'GUARD' 600000
    $j = Invoke-Check 'Nuova guardia SCM con registro e servizi simulati' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Guardia_SCM.ps1' 13 'GUARD' 300000
    $k = Invoke-Check 'Query SCM native reali in sola lettura' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_SCM_ReadOnly.ps1' 5 'GUARD' 300000
    $l = Invoke-Check 'Policy ACL cache specifica per CryptSvc (fixture)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_CacheAcl.ps1' 14 'GUARD' 300000
    $m = Invoke-Check 'Verificatore prova protetta (fixture)' $ps '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File Collaudo_Prova_Protetta.ps1' 14 'GUARD' 300000
    $results = @($a,$b,$c,$d,$e,$f,$g,$h,$i,$j,$k,$l,$m)
    $summary = Get-SuiteSummary $results
    $sum = $summary.Passed
    $protectedExpected = 7
    Log "`n=== DIAGNOSTICA CRYPTSVC E PFRO (SOLA LETTURA, NON CONTEGGIATA) ==="
    try { & (Join-Path $base 'Diagnostica_CryptSvc.ps1') | ForEach-Object { Log ([string]$_) } } catch { Log ('PRECHECK_UNAVAILABLE='+$_.Exception.Message) }

    Log "`n=== ACL REALI DELLE CACHE (SOLA LETTURA, NON CONTEGGIATE) ==="
    try { & (Join-Path $base 'Collaudo_CacheAcl.ps1') -RealReadOnly | ForEach-Object { Log ([string]$_) } } catch { Log ('CACHE_ACL_READONLY_UNAVAILABLE='+$_.Exception.Message) }
    Log 'La diagnostica ACL reale non autorizza reset; il gate di produzione resta obbligatorio.'

    $protectedPassed=0;$protectedStatus='SKIPPED_NON_ELEVATED_SUITE_FAILED';$protectedRC=-1
    if($summary.AllPassed){
        Log "`n=== ACL e area protetta reale | 7 casi, UAC ==="
        try{
            $bat=Join-Path $base 'WURA_Standalone_RC15.bat'
            if((Get-FileHash -LiteralPath $bat -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected['WURA_Standalone_RC15.bat']){throw 'BAT changed before UAC'}
            # Elevate the proof verifier, not CMD. A generic RC=0 is NOT an attestation.
            if($bat -match '[%!^&|<>()"\r\n]'){throw 'Estrarre in un percorso locale semplice, senza metacaratteri CMD'}
            $proof=Join-Path $base 'Verifica_Prova_Protetta.ps1'
            $proofBytes=[IO.File]::ReadAllBytes($proof)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$proofHash=[BitConverter]::ToString($sha.ComputeHash($proofBytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
            if($proofHash -cne $expected['Verifica_Prova_Protetta.ps1']){throw 'Proof verifier changed before UAC'}
            $arguments=New-ProtectedEvidenceArguments $bat $proofHash $expected['WURA_Standalone_RC15.bat']
            Log 'Accettare UAC: test protetto e verifica indipendente di nuovo rapporto, journal e rilascio sessione.'
            $ep=Start-Process -FilePath $ps -ArgumentList $arguments -WorkingDirectory $base -Verb RunAs -PassThru -Wait -ErrorAction Stop
            $protectedRC=$ep.ExitCode;$ep.Dispose()
            if($protectedRC -eq 73){$protectedPassed=$protectedExpected;$protectedStatus='PASS'}else{$protectedStatus='FAIL_OR_INCOMPLETE'}
        }catch{$protectedStatus='ERROR_OR_UAC_CANCELLED';Log ('PROTECTED_ERROR='+$_.Exception.Message)}
        Log "PROTECTED_SUITE_RESULT=$protectedStatus RC=$protectedRC PASS=$protectedPassed EXPECTED=$protectedExpected"
        Log 'RC=73 solo dopo verifica elevata del nuovo ProtectedSelfTest.txt (7 righe PASS esatte), ACL, journal OPEN/BUSY/IDLE/CLOSE e assenza di Active.session. RC=0 non certifica il test.'
    }
    Log "`n=== RIEPILOGO ==="
    foreach ($r in $results) { Log ("{0}: {1} {2}/{3}" -f $r.Name,$r.Status,$r.Passed,$r.Expected) }
    Log "Area protetta elevata: $protectedStatus $protectedPassed/$protectedExpected"
    $total=$sum+$protectedPassed
    $overall=if($summary.AllPassed -and $protectedStatus -ceq 'PASS' -and $protectedPassed -eq $protectedExpected){'PASS'}else{'FAIL_OR_INCOMPLETE'}
    Log "TOTAL_EXPECTED=$($summary.Expected+$protectedExpected) VERIFIED_PASS=$total OVERALL=$overall"
    Log 'Non certifica arresto SCM reale, reset avanzato sulle cache reali, RestoreHealth reale o persistenza dopo power loss. Non avviare i menu 4/R di questa build prima della verifica del rapporto.'
    $exitCode=if($overall -eq 'PASS'){0}else{1}
} catch { Log ('VALIDATOR_ERROR='+$_.Exception.Message) }
finally { $writer.Dispose(); Write-Host "`nRapporto: $report" }
exit $exitCode
