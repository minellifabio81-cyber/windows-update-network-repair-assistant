# Loaded as code into the elevated PowerShell process, after manifest verification.
# No production mutation beyond the BAT's existing protected test. No report export to user-writable TEMP.
function Confirm-ProtectedProof([string[]]$ReportRows,[string[]]$JournalRows) {
    $required=@('PASS PROTECTED_DIRECTORY_ACL','PASS PROTECTED_RECORD_ACL','PASS PROTECTED_DURABLE_APPEND','PASS PROTECTED_NO_OVERWRITE','PASS PROTECTED_PREFIX_REJECT','PASS PROTECTED_WRONG_KIND_REJECT','PASS PROTECTED_CACHE_ROOT_ACL','PROTECTED_TEST_TOTAL=7 PASS=7 FAIL=0')
    if(($ReportRows -join "`n") -cne ($required -join "`n")){throw 'Missing, duplicate or unexpected protected test evidence'}
    $events=@('OPEN','MENU_BUSY','MENU_IDLE','CLOSE')
    if($JournalRows.Count -ne $events.Count){throw 'Protected test journal incomplete or unexpected'}
    for($i=0;$i -lt $events.Count;$i++){
        if($JournalRows[$i] -cnotmatch ('\A\S+ SESSION '+$events[$i]+' Stamp= InitialBITS=UNKNOWN InitialWU=UNKNOWN InitialCrypt=UNKNOWN CacheBITS=UNKNOWN CacheWU=UNKNOWN\z')){throw 'Protected test journal sequence invalid'}
    }
}
function Assert-EvidenceObject([string]$Path,[bool]$Directory) {
    $a=[IO.File]::GetAttributes($Path)
    if(($a -band [IO.FileAttributes]::ReparsePoint) -or ([bool]($a -band [IO.FileAttributes]::Directory) -ne $Directory)){throw 'Unsafe evidence path'}
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-32-544','S-1-5-18')
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Untrusted evidence owner'}
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    foreach($r in $rules){if($r.AccessControlType -ne 'Allow' -or $r.IdentityReference.Value -notin $trusted){throw 'Untrusted evidence ACL'}}
    foreach($sid in $trusted){if(-not @($rules|Where-Object{$_.IdentityReference.Value -eq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)}).Count){throw 'Required evidence ACL missing'}}
}
function Get-EvidenceSessions([string]$Root) {
    if(Test-Path -LiteralPath $Root){
        Assert-EvidenceObject $Root $true
        Get-ChildItem -LiteralPath $Root -Directory -Force -ErrorAction Stop | Where-Object {$_.Name -cmatch '\ASession_[0-9]{1,5}(?:_[0-9]{1,5}){3}\z'} | ForEach-Object {$_.Name}
    }
}
function Get-ProtectedEvidenceRoot {
    $root=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'WindowsUpdateRepairAssistant.Secure'
    if(-not $env:ProgramData -or -not [string]::Equals([IO.Path]::GetFullPath($env:ProgramData),[IO.Path]::GetFullPath((Split-Path $root -Parent)),[StringComparison]::OrdinalIgnoreCase)){throw 'ProgramData root mismatch'}
    return $root
}
function Invoke-ProtectedBat([string]$Bat){
    & $Bat --test-protected | Out-Host
    return $LASTEXITCODE
}
function Invoke-ProtectedEvidence([string]$Bat,[string]$ExpectedHash) {
    if($ExpectedHash -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Invalid BAT digest'}
    if((Get-FileHash -LiteralPath $Bat -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedHash){throw 'BAT integrity before elevated test'}
    $root=Get-ProtectedEvidenceRoot
    $before=@(Get-EvidenceSessions $root)
    if(Test-Path -LiteralPath (Join-Path $root 'Active.session')){throw 'Previous session must be reviewed before certification'}
    $rc=Invoke-ProtectedBat $Bat
    if($rc -ne 0){throw "Protected BAT exit code $rc"}
    if((Get-FileHash -LiteralPath $Bat -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedHash){throw 'BAT integrity after elevated test'}
    $new=@(Get-EvidenceSessions $root | Where-Object {$_ -cnotin $before})
    if($new.Count -ne 1){throw 'Expected exactly one newly created protected session'}
    if(Test-Path -LiteralPath (Join-Path $root 'Active.session')){throw 'Protected session not released'}
    $session=Join-Path $root $new[0];Assert-EvidenceObject $session $true
    $logs=Join-Path $session 'Logs';Assert-EvidenceObject $logs $true
    $report=Join-Path $logs 'ProtectedSelfTest.txt';Assert-EvidenceObject $report $false
    $journal=Join-Path $logs 'MutationJournal.txt';Assert-EvidenceObject $journal $false
    Confirm-ProtectedProof ([IO.File]::ReadAllLines($report)) ([IO.File]::ReadAllLines($journal))
    Write-Host ('PROTECTED_EVIDENCE_VERIFIED '+$report)
}
