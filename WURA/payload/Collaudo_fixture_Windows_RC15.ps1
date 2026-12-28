param([string]$Bat = (Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OS -ne 'Windows_NT') { throw 'Usare Windows nella VM di collaudo.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Avviare Windows PowerShell 5.1 senza elevazione.'
}
$source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path)
$section = [regex]::Match($source, '(?ms)^:EnsureCleanupHelper\r\n.*?(?=^:VerifyCleanupHelperHash\r\n)')
$hashSection = [regex]::Match($source, '(?ms)^:VerifyCleanupHelperHash\r\n.*?(?=^:\w+\r\n)')
$encoded = ([regex]::Matches($section.Value, '(?m)^    echo ([A-Za-z0-9+/=]+)\r?$') |
    ForEach-Object { $_.Groups[1].Value }) -join ''
$expectedHash = [regex]::Match($hashSection.Value, '\b[0-9a-f]{64}\b').Value
if (-not $encoded -or -not $expectedHash) { throw 'Payload o checksum assente.' }

$base = Join-Path ([IO.Path]::GetTempPath()) ('WURA_RC15_dev2_1_Fixture_' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $base) { throw 'Collisione cartella fixture.' }
[void][IO.Directory]::CreateDirectory($base)
$helper = Join-Path $base 'cleanup.vbs'
$target = Join-Path $base 'target'
$deep = Join-Path $target 'sub dir'
[void][IO.Directory]::CreateDirectory($deep)
[IO.File]::WriteAllBytes($helper,[Convert]::FromBase64String($encoded))
if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "Checksum fixture non valido. Cartella $base"
}
$cscript = Join-Path $env:SystemRoot 'System32\cscript.exe'

function PutFile([string]$Directory, [string]$Name, [int]$Size, [int]$Days) {
    $file = Join-Path $Directory $Name
    [IO.File]::WriteAllBytes($file, [byte[]]::new($Size))
    [IO.File]::SetLastWriteTime($file, [DateTime]::Now.AddDays(-$Days))
    return $file
}
function RunHelper([string]$Mode) {
    $rows = & $cscript //nologo $helper $Mode $target 72 'exe,ps1'
    $code = $LASTEXITCODE
    $fields = @{}
    foreach ($row in $rows) {
        if ($row -notmatch '^([A-Z_]+)=([0-9]+(?:\.[0-9]+)?)$' -or $fields.ContainsKey($Matches[1])) {
            throw "Output helper inatteso in $Mode"
        }
        $fields.Add($Matches[1], $Matches[2])
    }
    return @{ RC=$code; Fields=$fields }
}
function Check([string]$Name, [bool]$Condition) {
    if (-not $Condition) { throw "FAIL $Name, fixture $base" }
    Write-Output "PASS $Name"
}

$old = PutFile $target 'old.tmp' 90 5
$zero = PutFile $deep 'empty.tmp' 0 5
$recent = PutFile $target ('recent' + [char]0xE0 + ' !.tmp') 110 0
$protected = PutFile $target 'protected.ps1' 120 5
$readonly = PutFile $target 'readonly.tmp' 130 5
[IO.File]::SetAttributes($readonly,[IO.FileAttributes]::ReadOnly)
$locked = PutFile $target 'locked.tmp' 150 5
$estimate = RunHelper 'estimateage'
Check 'anteprima con stima coerente' ($estimate.RC -eq 0 -and $estimate.Fields.TOTAL_BYTES -eq '600' -and
    $estimate.Fields.CANDIDATE_BYTES -eq '240' -and $estimate.Fields.EXCLUDED_BYTES -eq '360')
Check 'anteprima senza cancellazioni' ((Test-Path -LiteralPath $old) -and (Test-Path -LiteralPath $zero))

$handle = [IO.File]::Open($locked,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
try {
    $clean = RunHelper 'cleanage'
    Check 'pulizia parziale con file bloccato' ($clean.RC -ne 0 -and $clean.Fields.DELETED -eq '2' -and
        $clean.Fields.FAILED -ge 1 -and (Test-Path -LiteralPath $locked))
    Check 'file escludibili conservati' ((Test-Path -LiteralPath $recent) -and
        (Test-Path -LiteralPath $protected) -and (Test-Path -LiteralPath $readonly))
    Check 'cancellazione file vecchio e file vuoto' (-not (Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $zero))
} finally {
    $handle.Dispose()
}
$retry = RunHelper 'cleanage'
Check 'file sbloccato cancellato' ($retry.RC -eq 0 -and $retry.Fields.DELETED -eq '1')
$again = RunHelper 'cleanage'
Check 'ripetizione senza modifiche' ($again.RC -eq 0 -and $again.Fields.DELETED -eq '0')
Write-Output "Fixture e risultati consultabili in $base"
