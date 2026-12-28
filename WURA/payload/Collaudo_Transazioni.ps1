param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -eq 'Windows_NT'){
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Non eseguire il collaudo con privilegi elevati'}
}
$src=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path,[Text.Encoding]::ASCII)
$marker="`r`n:WURA_CACHE_PAYLOAD`r`n";$end="`r`n:WURA_CACHE_PAYLOAD_END`r`n"
$i=$src.IndexOf($marker,[StringComparison]::Ordinal);$j=$src.IndexOf($end,[StringComparison]::Ordinal)
if($i -lt 0 -or $j -le $i){throw 'Cache payload markers'}
$payload=$src.Substring($i+$marker.Length,$j-$i-$marker.Length+2)
$hash=[Security.Cryptography.SHA256]::Create();try{$actual=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::ASCII.GetBytes($payload))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
if(-not $src.Contains("if(`$actual -cne '$actual'){throw 'Cache payload SHA256 mismatch'}")){throw 'Cache payload integrity'}
$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($payload,[ref]$t,[ref]$e)
if($e.Count){throw ('Cache payload syntax: '+$e[0].Message)}
# Load only declarations, never the production entrypoint. Exact functions from embedded payload.
$funcs=@($ast.EndBlock.Statements|Where-Object{$_ -is [System.Management.Automation.Language.FunctionDefinitionAst]})
if($funcs.Count -lt 15){throw 'Production declarations missing'}
$script:IdPattern='[0-9A-F]{48}:[0-9A-F]{16}';$script:StampPattern='[0-9]{8}_[0-9]{6}_[0-9]{1,5}';$script:SessionPattern='[0-9]{1,5}(?:_[0-9]{1,5}){3}'
foreach($f in $funcs){. ([ScriptBlock]::Create($f.Extent.Text))}
# Extract C# directly from payload and compile original. On Windows compile a fixture-only root adaptation separately.
$m=[regex]::Match($payload,"(?ms)\`$script:NativeSource=@'\r\n(.*?)\r\n'@")
if(-not $m.Success){throw 'Native source not found'}
$native=$m.Groups[1].Value
# Compile the original under a different type name; never instantiate the production type.
Add-Type -TypeDefinition ($native.Replace('WuraCacheIdentity','WuraCacheIdentityCompileCheck')) -Language CSharp -ErrorAction Stop
if($env:OS -eq 'Windows_NT'){
    $old='string win=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));'
    $old2='if(!String.Equals(win,Path.GetFullPath(Environment.GetEnvironmentVariable("SystemRoot")),StringComparison.OrdinalIgnoreCase))throw new IOException("Windows root mismatch");'
    if(([regex]::Matches($native,[regex]::Escape($old))).Count -ne 1 -or ([regex]::Matches($native,[regex]::Escape($old2))).Count -ne 1){throw 'Fixture isolation mismatch'}
    $replace=@'
string fixture=Environment.GetEnvironmentVariable("WURA_STANDALONE_FIXTURE_NAME");
        if(!System.Text.RegularExpressions.Regex.IsMatch(fixture??"",@"\AWURA_Standalone_Fixture_[0-9a-f]{32}\z"))throw new IOException("Fixture name required");
        string win=Path.Combine(Path.GetTempPath(),fixture,"FakeWindows");
'@
    $adapted=$native.Replace($old,$replace).Replace($old2,'')
    if($adapted.Contains('Environment.SpecialFolder.Windows') -or $adapted.Contains('GetEnvironmentVariable("SystemRoot")')){throw 'Fixture still references real Windows'}
    Add-Type -TypeDefinition $adapted -Language CSharp -ErrorAction Stop
}else{Add-Type -Path (Join-Path $PSScriptRoot 'CacheIdentityLinuxFixture.cs') -ErrorAction Stop}
$script:pass=0;$script:fail=0
function Case($Name,[scriptblock]$Body){try{&$Body;$script:pass++;"PASS $Name"}catch{$script:fail++;"FAIL $Name | $($_.Exception.Message) | line=$($_.InvocationInfo.ScriptLineNumber)"}}
function Eq($Actual,$Expected){if($Actual -cne $Expected){throw "expected=$Expected actual=$Actual"}}
function Refused([scriptblock]$Body){$failed=$false;try{$null=&$Body}catch{$failed=$true};if(-not $failed){throw 'Expected refusal'}}
function Fixture([scriptblock]$Body){
    $name='WURA_Standalone_Fixture_'+[Guid]::NewGuid().ToString('N');$env:WURA_STANDALONE_FIXTURE_NAME=$name
    $script:FixtureRoot=Join-Path ([IO.Path]::GetTempPath()) $name
    [void][IO.Directory]::CreateDirectory((Join-Path $script:FixtureRoot 'FakeWindows/System32'))
    $script:SecureRoot=Join-Path $script:FixtureRoot 'Protected';$script:Session='1_2_3_4'
    $script:Backups=Join-Path $script:SecureRoot 'Session_1_2_3_4/Backups';$script:Work=Join-Path $script:SecureRoot 'Session_1_2_3_4/Work'
    [void][IO.Directory]::CreateDirectory($script:Backups);[void][IO.Directory]::CreateDirectory($script:Work)
    $script:GuardCount=0;$script:GuardFailAt=0;$script:GuardPersistent=$false;$script:GuardScopes=@();$script:TransactionStarted=$false;$env:CACHE_ADVANCED='NO'
    try{&$Body}finally{Remove-Item Env:WURA_STANDALONE_FIXTURE_NAME -ErrorAction SilentlyContinue}
}
# Explicit test doubles for ACL/SCM/registry only. File creation, parsing, append and moves are real fixture operations.
function Assert-ProtectedPath([string]$Path,[bool]$Directory){
    $p=[IO.Path]::GetFullPath($Path);$prefix=$script:FixtureRoot+[IO.Path]::DirectorySeparatorChar
    if(-not $p.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Fixture escaped'}
    $a=[IO.File]::GetAttributes($p);if(($a -band [IO.FileAttributes]::ReparsePoint) -or ([bool]($a -band [IO.FileAttributes]::Directory) -ne $Directory)){throw 'Fixture unsafe path'}
}
function Set-ProtectedRecordOwner([string]$Path){Assert-ProtectedPath $Path ([IO.Directory]::Exists($Path))}
function Initialize-ProductionContext {Assert-ProtectedPath $script:Backups $true;Assert-ProtectedPath $script:Work $true}
function Assert-CacheRootAcl([string]$Path){Assert-ProtectedPath $Path $true}
function Assert-ProductionGate([string]$Scope){$script:GuardCount++;$script:GuardScopes+= $Scope;if($script:GuardFailAt -gt 0 -and ($script:GuardCount -eq $script:GuardFailAt -or ($script:GuardPersistent -and $script:GuardCount -ge $script:GuardFailAt))){throw 'Fixture guard failed'}}
function Read-Host($Prompt){return '1'}
function Act([string]$Action,[string]$Tag,[string]$Stamp){$script:TransactionStarted=$false;Invoke-ProductionAction $Action $Tag $Stamp}
function Native([string]$Tag='SD',[string]$BackupStamp='20261207_100000_1',[string]$SavedStamp='20261207_100001_2'){[WuraCacheIdentity]::new($Tag,$BackupStamp,$SavedStamp)}
$stamp='20261207_100000_1';$saved='20261207_100001_2';$id=('A'*48)+':'+('B'*16);$other=('C'*48)+':'+('D'*16);$parent=('E'*48)+':'+('F'*16)
$cacheHeader=@('WURA_CACHE_V1','SESSION=1_2_3_4','TAG=SD',('STAMP='+$stamp),('PARENT='+$parent),('OBJECT='+$id))
$swapHeader=@('WURA_ROLLBACK_V1','SESSION=1_2_3_4','TAG=SD',('STAMP='+$saved),'SOURCE_KIND=CACHE','SOURCE_SESSION=1_2_3_4',('SOURCE_STAMP='+$stamp),('PARENT='+$parent),('CURRENT='+$id),('BACKUP='+$other))
foreach($pair in @(@('PENDING','RENAME_INTENT'),@('NOT_MOVED','RENAME_INTENT','RENAME_NOT_MOVED'),@('VERIFIED','RENAME_INTENT','RENAME_VERIFIED'),@('COMPENSATION_PENDING','RENAME_INTENT','RENAME_VERIFIED','COMPENSATE_INTENT'),@('COMPENSATED','RENAME_INTENT','RENAME_VERIFIED','COMPENSATE_INTENT','COMPENSATE_VERIFIED'))){
    Case ('CACHE_RECORD_'+$pair[0]) {Eq (Parse-CacheRecord (@($cacheHeader)+@($pair[1..($pair.Count-1)])) '1_2_3_4' 'SD' $stamp).Status $pair[0]}
}
Case 'TOKEN_TAG_PREFIX_REJECT' {Refused {Assert-Token 'SD_foreign' 'SD|CR'}}
Case 'TOKEN_TAG_SUFFIX_REJECT' {Refused {Assert-Token 'foreign_CR' 'SD|CR'}}
Case 'TOKEN_SOURCE_KIND_PREFIX_REJECT' {Refused {Assert-Token 'CACHE_foreign' 'CACHE|PRESERVED'}}
Case 'TOKEN_SOURCE_KIND_SUFFIX_REJECT' {Refused {Assert-Token 'foreign_PRESERVED' 'CACHE|PRESERVED'}}
Case 'CACHE_RECORD_FALSE_COMMIT' {Refused {Parse-CacheRecord (@($cacheHeader)+'RENAME_VERIFIED') '1_2_3_4' 'SD' $stamp}}
Case 'CACHE_RECORD_WRONG_SESSION' {Refused {Parse-CacheRecord (@($cacheHeader)+'RENAME_INTENT') '9_2_3_4' 'SD' $stamp}}
Case 'CACHE_RECORD_WRONG_TAG' {Refused {Parse-CacheRecord (@($cacheHeader)+'RENAME_INTENT') '1_2_3_4' 'CR' $stamp}}
Case 'CACHE_RECORD_WRONG_STAMP' {Refused {Parse-CacheRecord (@($cacheHeader)+'RENAME_INTENT') '1_2_3_4' 'SD' $saved}}
Case 'CACHE_RECORD_TRAVERSAL' {Refused {Parse-CacheRecord (@($cacheHeader)+'RENAME_INTENT') '1_2_3_4' 'SD' '../bad'}}
$seq=@('PLAN','SAVE_INTENT','SAVE_VERIFIED','RESTORE_INTENT','RESTORE_VERIFIED','COMMIT')
for($i=1;$i -le $seq.Count;$i++){Case ('SWAP_RECORD_PREFIX_'+$i) {Eq (Parse-SwapRecord (@($swapHeader)+@($seq[0..($i-1)])) '1_2_3_4' 'SD' $saved).Status $(if($i -eq 6){'COMMITTED'}else{'PENDING'})}}
Case 'SWAP_RECORD_FALSE_COMMIT' {Refused {Parse-SwapRecord (@($swapHeader)+'PLAN'+'COMMIT') '1_2_3_4' 'SD' $saved}}
Case 'SWAP_RECORD_COMPENSATED' {Eq (Parse-SwapRecord (@($swapHeader)+@('PLAN','SAVE_INTENT','SAVE_VERIFIED','COMPENSATE_INTENT','COMPENSATE_VERIFIED','ABORT')) '1_2_3_4' 'SD' $saved).Status 'COMPENSATED'}
Case 'SWAP_RECORD_ABORT_NO_MOVE' {Eq (Parse-SwapRecord (@($swapHeader)+@('PLAN','ABORT_NO_MOVE')) '1_2_3_4' 'SD' $saved).Status 'NOT_MOVED'}
Case 'SWAP_RECORD_BAD_COMPENSATION' {Refused {Parse-SwapRecord (@($swapHeader)+@('PLAN','COMPENSATE_INTENT')) '1_2_3_4' 'SD' $saved}}
Case 'RECORD_DURABLE_APPEND' {Fixture {$p=Join-Path $script:Backups 'test.txt';New-ProtectedRecord $p @('FIRST');Add-ProtectedEvent $p 'SECOND' @('FIRST');Eq ((Read-StrictLines $p)-join '|') 'FIRST|SECOND'}}
Case 'RECORD_CREATE_NEW_ONLY' {Fixture {$p=Join-Path $script:Backups 'test.txt';New-ProtectedRecord $p @('FIRST');Refused {New-ProtectedRecord $p @('OTHER')};Eq ((Read-StrictLines $p)-join '|') 'FIRST'}}
Case 'RECORD_EXPECTED_PREFIX' {Fixture {$p=Join-Path $script:Backups 'test.txt';New-ProtectedRecord $p @('FIRST');Refused {Add-ProtectedEvent $p 'SECOND' @('WRONG')};Eq ((Read-StrictLines $p)-join '|') 'FIRST'}}
Case 'RECORD_PARTIAL_LINE' {Fixture {$p=Join-Path $script:Backups 'test.txt';New-ProtectedRecord $p @('FIRST');[IO.File]::AppendAllText($p,'PARTIAL');Refused {Read-StrictLines $p}}}
Case 'RECORD_OVERSIZE' {Fixture {$p=Join-Path $script:Backups 'test.txt';[IO.File]::WriteAllText($p,'X'*8193);Refused {Read-StrictLines $p}}}
Case 'RECORD_ENCODING' {Fixture {$p=Join-Path $script:Backups 'test.txt';[IO.File]::WriteAllBytes($p,[byte[]]@(1,13,10));Refused {Read-StrictLines $p}}}
Case 'RENAME_AND_MANUAL_ROLLBACK_SD' {Fixture {
    $n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME SD $stamp) 0;Eq $n.Id('backup') $old;Eq (Read-CacheRecord '1_2_3_4' SD $stamp).Status 'VERIFIED';[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$new=$n.Id('current');Eq (Act SELECT SD $saved) 0;Eq (Act SWAP SD $saved) 0;Eq $n.Id('current') $old;Eq $n.Id('preserved') $new;Eq $n.Id('backup') 'ABSENT';$p=Join-Path $script:Backups ('Rollback_SD_'+$saved+'.txt');Eq (Parse-SwapRecord (Read-StrictLines $p) '1_2_3_4' SD $saved).Status 'COMMITTED';if(@($script:GuardScopes|Where-Object{$_ -cne 'CONS'}).Count){throw 'Scope mismatch'}}finally{$n.Dispose()}
}}
Case 'RENAME_CONSERVATIVE_CR_FORBIDDEN' {Fixture {$n=Native CR;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$id0=$n.Id('current');Refused {Act RENAME CR $stamp};Eq $n.Id('current') $id0;Eq $n.Id('backup') 'ABSENT'}finally{$n.Dispose()}}}
Case 'RENAME_ADVANCED_CR' {Fixture {$env:CACHE_ADVANCED='YES';$n=Native CR;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME CR $stamp) 0;Eq $n.Id('backup') $old;if(@($script:GuardScopes|Where-Object{$_ -cne 'ADV'}).Count){throw 'Scope mismatch'}}finally{$n.Dispose()}}}
Case 'ADVANCED_COMPENSATION_SAME_ID' {Fixture {$env:CACHE_ADVANCED='YES';$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME SD $stamp) 0;Eq (Act COMPENSATE SD $stamp) 0;Eq $n.Id('current') $old;Eq $n.Id('backup') 'ABSENT';Eq (Read-CacheRecord '1_2_3_4' SD $stamp).Status 'COMPENSATED'}finally{$n.Dispose()}}}
Case 'LEGACY_NAME_NOT_AUTHORIZED' {Fixture {$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('backup'));Eq @(Get-VerifiedCandidates SD).Count 0;Eq (Act SELECT SD $saved) 1}finally{$n.Dispose()}}}
Case 'REPLACED_BACKUP_NOT_AUTHORIZED' {Fixture {$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));Eq (Act RENAME SD $stamp) 0;[IO.Directory]::Move($n.PathFor('backup'),($n.PathFor('backup')+'.old'));[void][IO.Directory]::CreateDirectory($n.PathFor('backup'));Eq @(Get-VerifiedCandidates SD).Count 0;Eq (Act SELECT SD $saved) 1}finally{$n.Dispose()}}}
Case 'SELECTED_BACKUP_CHANGED_BLOCKED' {Fixture {$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));Eq (Act RENAME SD $stamp) 0;[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act SELECT SD $saved) 0;[IO.Directory]::Move($n.PathFor('backup'),($n.PathFor('backup')+'.old'));[void][IO.Directory]::CreateDirectory($n.PathFor('backup'));Refused {Act SWAP SD $saved};Eq $n.Id('current') $old;Eq $n.Id('preserved') 'ABSENT'}finally{$n.Dispose()}}}
Case 'RENAME_GUARD_FAIL_NO_MOVE' {Fixture {$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');$script:GuardFailAt=2;Eq (Act RENAME SD $stamp) 1;Eq $n.Id('current') $old;Eq (Read-CacheRecord '1_2_3_4' SD $stamp).Status 'NOT_MOVED'}finally{$n.Dispose()}}}
Case 'RENAME_POST_GUARD_FAILURE_PENDING' {Fixture {$n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');$script:GuardFailAt=3;Refused {Act RENAME SD $stamp};Eq $n.Id('backup') $old;Eq (Read-CacheRecord '1_2_3_4' SD $stamp).Status 'PENDING';Eq $script:TransactionStarted $true}finally{$n.Dispose()}}}
Case 'ROLLBACK_BACKUP_PREVIOUS_SESSION' {Fixture {
    $n=Native;try{
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME SD $stamp) 0
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$new=$n.Id('current')
        $script:Session='5_6_7_8';$script:Backups=Join-Path $script:SecureRoot 'Session_5_6_7_8/Backups';$script:Work=Join-Path $script:SecureRoot 'Session_5_6_7_8/Work'
        [void][IO.Directory]::CreateDirectory($script:Backups);[void][IO.Directory]::CreateDirectory($script:Work)
        Eq (Act SELECT SD $saved) 0;Eq (Act SWAP SD $saved) 0;Eq $n.Id('current') $old;Eq $n.Id('preserved') $new
        $p=Join-Path $script:Backups ('Rollback_SD_'+$saved+'.txt');$r=Parse-SwapRecord (Read-StrictLines $p) '5_6_7_8' SD $saved
        Eq $r.Status 'COMMITTED';Eq $r.SourceSession '1_2_3_4'
    }finally{$n.Dispose()}
}}
Case 'ROLLBACK_CR_REQUIRES_ADV_SCOPE' {Fixture {
    $env:CACHE_ADVANCED='YES';$n=Native CR;try{
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME CR $stamp) 0
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$new=$n.Id('current');Eq (Act SELECT CR $saved) 0;Eq (Act SWAP CR $saved) 0
        Eq $n.Id('current') $old;Eq $n.Id('preserved') $new
        if(@($script:GuardScopes|Where-Object{$_ -cne 'ADV'}).Count){throw 'Scope mismatch'}
    }finally{$n.Dispose()}
}}
Case 'ROLLBACK_PRESERVED_DESTINATION_COLLISION' {Fixture {
    $n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));Eq (Act RENAME SD $stamp) 0;[void][IO.Directory]::CreateDirectory($n.PathFor('current'));$current=$n.Id('current');Eq (Act SELECT SD $saved) 0;[void][IO.Directory]::CreateDirectory($n.PathFor('preserved'));$foreign=$n.Id('preserved');Refused {Act SWAP SD $saved};Eq $n.Id('current') $current;Eq $n.Id('preserved') $foreign}finally{$n.Dispose()}
}}
Case 'MALFORMED_PROVENANCE_EXCLUDED' {Fixture {
    $n=Native;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));Eq (Act RENAME SD $stamp) 0;$p=Get-CacheRecordPath '1_2_3_4' SD $stamp;[IO.File]::AppendAllText($p,"FORGED`r`n");Eq @(Get-VerifiedCandidates SD).Count 0}finally{$n.Dispose()}
}}
Case 'READ_ONLY_RECOVERY_REPORT' {Fixture {
    function Initialize-RootContext {Assert-ProtectedPath $script:SecureRoot $true}
    $lock=Join-Path $script:SecureRoot 'Active.session';[IO.File]::WriteAllText($lock,'1_2_3_4',[Text.Encoding]::ASCII)
    $p=Get-CacheRecordPath '1_2_3_4' SD $stamp;New-ProtectedRecord $p (@($cacheHeader)+'RENAME_INTENT');$before=[IO.File]::ReadAllText($p)
    $report=(Show-RecoveryRecords 6>&1 | Out-String);if($report -notmatch 'journal=PENDING' -or $report -notmatch 'ReviewRequired=1'){throw 'Pending report missing'}
    Eq ([IO.File]::ReadAllText($p)) $before;Eq ([IO.File]::ReadAllText($lock)) '1_2_3_4'
}}
Case 'ROLLBACK_CAN_RESTORE_PRESERVED_CACHE' {Fixture {
    $n=Native;try{
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$old=$n.Id('current');Eq (Act RENAME SD $stamp) 0
        [void][IO.Directory]::CreateDirectory($n.PathFor('current'));$new=$n.Id('current');Eq (Act SELECT SD $saved) 0;Eq (Act SWAP SD $saved) 0
        $third='20261207_100002_3';$available=@(Get-UniqueCandidates SD);Eq $available.Count 1;Eq $available[0].Kind 'PRESERVED';Eq $available[0].Id $new
        Eq (Act SELECT SD $third) 0;Eq (Act SWAP SD $third) 0
        $rev=[WuraCacheIdentity]::new('SD',$saved,$third,$true);try{Eq $rev.Id('current') $new;Eq $rev.Id('preserved') $old;Eq $rev.Id('backup') 'ABSENT'}finally{$rev.Dispose()}
        $r=Parse-SwapRecord (Read-StrictLines (Join-Path $script:Backups ('Rollback_SD_'+$third+'.txt'))) '1_2_3_4' SD $third;Eq $r.SourceKind 'PRESERVED';Eq $r.Status 'COMMITTED'
    }finally{$n.Dispose()}
}}
Case 'PROTECTED_SELFTEST_LOGIC_WITH_ACL_MOCK' {Fixture {$result=@(Invoke-ProtectedSelfTest 6>&1);Eq $result[-1] 0;if(($result -join "`n") -notmatch 'PROTECTED_TEST_TOTAL=7 PASS=7 FAIL=0'){throw 'Protected smoke protocol missing'}}}
function SwapFixture([int]$FailAt,[bool]$Persistent,[string]$ExpectedState,[string]$ExpectedOutcome,[string]$FailJournal=''){
    Fixture {
        $n=Native;try{
            [void][IO.Directory]::CreateDirectory($n.PathFor('current'));[void][IO.Directory]::CreateDirectory($n.PathFor('backup'));$c=$n.Id('current');$b=$n.Id('backup')
            $p=Join-Path $script:Backups 'swap.txt';$script:TestRows=@('PLAN');New-ProtectedRecord $p $script:TestRows
            $script:GuardFailAt=$FailAt;$script:GuardPersistent=$Persistent
            $write={param($event) if($event -ceq $FailJournal){throw 'Fixture journal failure'};Add-ProtectedEvent $p $event $script:TestRows;$script:TestRows+=$event}
            $guard={Assert-ProductionGate CONS};$result='THREW'
            try{$result=Invoke-VerifiedSwap $n $c $b $guard $write}catch{if($ExpectedOutcome -cne 'THREW'){throw}}
            Eq $result $ExpectedOutcome;Eq (Get-SwapState $n $c $b) $ExpectedState
        }finally{$n.Dispose()}
    }
}
Case 'SWAP_SUCCESS' {SwapFixture 0 $false RESTORED COMMITTED}
Case 'SWAP_BLOCK_BEFORE_INTENT' {SwapFixture 1 $true READY ABORT_NO_MOVE}
Case 'SWAP_BLOCK_BEFORE_FIRST_MOVE' {SwapFixture 2 $true READY ABORT_NO_MOVE}
Case 'SWAP_COMPENSATES_AFTER_FIRST_MOVE' {SwapFixture 3 $false READY COMPENSATED}
Case 'SWAP_GUARD_LOST_AFTER_FIRST_MOVE' {SwapFixture 3 $true SAVED THREW}
Case 'SWAP_COMPENSATES_BEFORE_SECOND_MOVE' {SwapFixture 5 $false READY COMPENSATED}
Case 'SWAP_GUARD_LOST_AFTER_SECOND_MOVE' {SwapFixture 6 $true RESTORED THREW}
Case 'SWAP_JOURNAL_FAIL_BEFORE_FIRST_MOVE' {SwapFixture 0 $false READY THREW 'SAVE_INTENT'}
Case 'SWAP_JOURNAL_FAIL_AFTER_FIRST_MOVE' {SwapFixture 0 $false SAVED THREW 'SAVE_VERIFIED'}
Case 'SWAP_JOURNAL_FAIL_AFTER_SECOND_MOVE' {SwapFixture 0 $false RESTORED THREW 'RESTORE_VERIFIED'}
Case 'SWAP_JOURNAL_FAIL_COMMIT' {SwapFixture 0 $false RESTORED THREW 'COMMIT'}
# Windows-only checks on the actual adapted production adapter. No deletion is performed.
if($env:OS -eq 'Windows_NT'){
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class WuraDeleteAccessProbe {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    public static int Probe(string path){using(SafeFileHandle h=CreateFileW(path,0x10000,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){return h.IsInvalid?Marshal.GetLastWin32Error():0;}}
}
'@ -Language CSharp -ErrorAction Stop
    Case 'PRODUCTION_ROOT_PIN_NATIVE' {Fixture {$n=Native;try{$root=[IO.Path]::GetDirectoryName($n.PathFor('current'));Refused {[IO.Directory]::Move($root,$root+'.moved')};if(-not [IO.Directory]::Exists($root) -or [IO.Directory]::Exists($root+'.moved')){throw 'Root moved'}}finally{$n.Dispose()}}}
    Case 'PRODUCTION_ROOT_DELETE_SHARE_NATIVE' {Fixture {$n=Native;try{$root=[IO.Path]::GetDirectoryName($n.PathFor('current'));Eq ([WuraDeleteAccessProbe]::Probe($root)) 32}finally{$n.Dispose()}}}
    Case 'PRODUCTION_ROOT_RELEASE_NATIVE' {Fixture {$n=Native;try{$root=[IO.Path]::GetDirectoryName($n.PathFor('current'))}finally{$n.Dispose()};[IO.Directory]::Move($root,$root+'.moved');[IO.Directory]::Move($root+'.moved',$root);if(-not [IO.Directory]::Exists($root)){throw 'Root release failed'}}}
}
"TOTAL=$($script:pass+$script:fail) PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1}
