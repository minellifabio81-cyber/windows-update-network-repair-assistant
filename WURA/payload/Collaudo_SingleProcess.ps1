param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -eq 'Windows_NT'){
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Non elevated required'}
}
# Exact original transaction fixture loader (SCM and ACL mocked, real fixture directory moves).
$fixtureFile=Join-Path $PSScriptRoot 'Collaudo_Transazioni.ps1'
$fixtureText=[IO.File]::ReadAllText($fixtureFile)
$cut=$fixtureText.IndexOf("`n"+'$stamp=');if($cut -lt 0){throw 'Fixture boundary'}
$labRoot=$PSScriptRoot
. ([scriptblock]::Create($fixtureText.Substring(0,$cut).Replace('$PSScriptRoot','$labRoot'))) -Bat $Bat
$stamp='20261207_100000_1';$saved='20261207_100001_2'
$script:JournalBody=(Get-Command Write-SingleJournal).ScriptBlock
$script:WaitBody=(Get-Command Wait-SingleService).ScriptBlock
$script:ObserveBody=(Get-Command Observe-SingleStopped).ScriptBlock
$script:SingleCase=''
function Get-SingleService([string]$Name){
    if($script:QueryFault -eq $Name){throw 'Fixture query error'}
    $state=$script:States[$Name];if($null -eq $state){throw 'Fixture unknown name'}
    [pscustomobject]@{State=$state;Accepted=1;Pid=$(if($state -eq 1){0}else{100});CheckPoint=0;WaitHint=0}
}
function Send-SingleStop([string]$Name){
    $script:Calls+=('STOP '+$Name)
    if($script:SingleCase -eq 'STOP_REFUSED' -and $Name -eq 'cryptsvc'){throw 'Fixture stop request refused'}
    $script:States[$Name]=1
    if($script:SingleCase -eq 'REACTIVATE' -and $Name -eq 'cryptsvc'){$script:States[$Name]=4}
    if($script:SingleCase -eq 'ORIGINAL_STOPPED_CHANGED' -and $Name -eq 'wuauserv'){$script:States.bits=4}
}
function Send-SingleStart([string]$Name){
    $script:Calls+=('START '+$Name)
    if($script:SingleCase -eq 'RESTORE_FAIL' -and $Name -eq 'cryptsvc'){throw 'Fixture start failure'}
    $script:States[$Name]=4
}
function Wait-SingleService([string]$Name,[int]$Target){if((Get-SingleService $Name).State -ne $Target){throw 'Fixture wait target not satisfied'}}
function Assert-ProductionGate([string]$Scope,[bool]$PreflightOnly=$false){
    if($Scope -ne 'ADV' -or -not $script:SingleProcessActive){throw 'Fixture scope violation'}
    $script:GuardScopes+=$Scope
    if($script:SingleCase -eq 'PFRO_BEFORE_STOP'){throw 'Fixture PFRO'}
    if($PreflightOnly){return}
    if($script:SingleCase -eq 'PROBE_REACTIVATE'){$script:ProbeGuards++;if($script:ProbeGuards -ge 3){$script:States.cryptsvc=4}}
    foreach($n in 'bits','wuauserv','cryptsvc'){if($script:States[$n] -ne 1){throw ('Fixture running '+$n)}}
    if($Tag -eq 'CR' -and $Action -eq 'RENAME'){
        $script:CRGuards++
        if($script:SingleCase -eq 'CR_NO_MOVE' -and $script:CRGuards -eq 2){throw 'Fixture CR refused before move'}
        if($script:SingleCase -eq 'CR_UNCERTAIN' -and $script:CRGuards -eq 3){throw 'Fixture post-CR guard failed'}
        if($script:SingleCase -eq 'COMPENSATION_BLOCKED' -and $script:CRGuards -eq 2){$script:States.cryptsvc=4;throw 'Fixture service reactivated'}
    }
    if($Tag -eq 'SD' -and $Action -eq 'RENAME'){
        $script:SDGuards++
        if($script:SingleCase -eq 'SD_NO_MOVE' -and $script:SDGuards -eq 2){throw 'Fixture SD refused before move'}
    }
}
function Write-SingleJournal([string]$Target,[string]$Event,$Original){
    if(($script:SingleCase -eq 'JOURNAL_STOP_FAIL' -and $Target -eq 'cryptsvc' -and $Event -eq 'STOP_INTENT') -or
       ($script:SingleCase -eq 'JOURNAL_RESTORE_FAIL' -and $Target -eq 'cryptsvc' -and $Event -eq 'RESTORE_INTENT') -or
       ($script:SingleCase -eq 'JOURNAL_FINAL_FAIL' -and $Event -eq 'SERVICES_VERIFIED') -or
       ($script:SingleCase -eq 'JOURNAL_SD_FAIL' -and $Target -eq 'SD' -and $Event -eq 'RENAME_VERIFIED')){throw 'Fixture journal failure'}
    & $script:JournalBody $Target $Event $Original
}
function New-Setup([string]$Mode){
    $script:SingleCase=$Mode;$script:States=@{bits=1;wuauserv=4;cryptsvc=4};$script:Calls=@();$script:QueryFault='';$script:CRGuards=0;$script:SDGuards=0;$script:ProbeGuards=0
    $env:RESETSTAMP=$stamp
    $logs=Join-Path $script:SecureRoot 'Session_1_2_3_4/Logs';[void][IO.Directory]::CreateDirectory($logs)
    $env:MUTATION_JOURNAL=Join-Path $logs 'MutationJournal.txt';[IO.File]::WriteAllText($env:MUTATION_JOURNAL,"OPEN`r`n")
    foreach($tag in 'SD','CR'){$n=Native $tag;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));[IO.File]::WriteAllText((Join-Path ($n.PathFor('current')) 'sentinel.txt'),$tag)}finally{$n.Dispose()}}
}
function Assert-Paths([string]$Tag,[string]$Where){
    $n=Native $Tag;try{
        $other=if($Where -eq 'current'){'backup'}else{'current'}
        Eq $n.Id($other) 'ABSENT'
        Eq ([IO.File]::ReadAllText((Join-Path ($n.PathFor($Where)) 'sentinel.txt'))) $Tag
    }finally{$n.Dispose()}
}
function Assert-Restored{Eq $script:States.bits 1;Eq $script:States.wuauserv 4;Eq $script:States.cryptsvc 4;Eq $script:SingleProcessActive $false}
function Assert-Journal([string]$Needle){if(-not [IO.File]::ReadAllText($env:MUTATION_JOURNAL).Contains($Needle)){throw ('Missing journal '+$Needle)}}
Case 'SINGLE_ADV_SUCCESS' {Fixture {New-Setup NORMAL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 0;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR backup;Eq ($script:Calls -join ',') 'STOP wuauserv,STOP cryptsvc,START cryptsvc,START wuauserv';Assert-Journal 'SD RENAME_VERIFIED';Assert-Journal 'CR RENAME_VERIFIED';Assert-Journal 'SESSION SERVICES_VERIFIED'}}
Case 'SINGLE_ADV_PFRO_BEFORE_STOP' {Fixture {New-Setup PFRO_BEFORE_STOP;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Eq $script:Calls.Count 0;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ADV_INVALID_STAMP' {Fixture {New-Setup NORMAL;Refused {Invoke-SingleCritical ADV_RESET '../bad'};Eq $script:Calls.Count 0}}
Case 'SINGLE_ADV_INVALID_MODE' {Fixture {New-Setup NORMAL;Refused {Invoke-SingleCritical RENAME $stamp};Eq $script:Calls.Count 0}}
Case 'SINGLE_ADV_CR_STOP_REFUSED' {Fixture {New-Setup STOP_REFUSED;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ADV_CR_REACTIVATED' {Fixture {New-Setup REACTIVATE;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ADV_SD_NO_MOVE' {Fixture {New-Setup SD_NO_MOVE;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Assert-Journal 'SD RENAME_NOT_MOVED'}}
Case 'SINGLE_ADV_CR_NO_MOVE_COMPENSATED' {Fixture {New-Setup CR_NO_MOVE;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Assert-Journal 'SD ROLLBACK_VERIFIED'}}
Case 'SINGLE_ADV_CR_UNCERTAIN' {Fixture {New-Setup CR_UNCERTAIN;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR backup;Eq (Read-CacheRecord '1_2_3_4' CR $stamp).Status PENDING}}
Case 'SINGLE_ADV_COMPENSATION_BLOCKED' {Fixture {New-Setup COMPENSATION_BLOCKED;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR current}}
Case 'SINGLE_ADV_RESTORE_FAIL' {Fixture {New-Setup RESTORE_FAIL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Eq $script:States.wuauserv 4;Eq $script:States.cryptsvc 1;Assert-Paths SD backup;Assert-Paths CR backup}}
Case 'SINGLE_ADV_JOURNAL_STOP_FAIL' {Fixture {New-Setup JOURNAL_STOP_FAIL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Eq ($script:Calls -join ',') 'STOP wuauserv,START wuauserv'}}
Case 'SINGLE_ADV_JOURNAL_RESTORE_FAIL' {Fixture {New-Setup JOURNAL_RESTORE_FAIL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR backup}}
Case 'SINGLE_ADV_JOURNAL_FINAL_FAIL' {Fixture {New-Setup JOURNAL_FINAL_FAIL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR backup}}
Case 'SINGLE_ADV_JOURNAL_AFTER_SD_FAIL' {Fixture {New-Setup JOURNAL_SD_FAIL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Assert-Restored;Assert-Paths SD backup;Assert-Paths CR current}}
Case 'SINGLE_ADV_UNTOUCHED_STARTED' {Fixture {New-Setup ORIGINAL_STOPPED_CHANGED;Eq (Invoke-SingleCritical ADV_RESET $stamp) 20;Eq $script:States.bits 4;Eq $script:States.wuauserv 4;Eq (@($script:Calls|Where-Object{$_ -eq 'STOP bits'}).Count) 0;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ADV_CAPTURE_ERROR' {Fixture {New-Setup NORMAL;$script:QueryFault='cryptsvc';Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Eq $script:Calls.Count 0;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ADV_DEST_COLLISION' {Fixture {New-Setup NORMAL;$n=Native CR;try{[void][IO.Directory]::CreateDirectory($n.PathFor('backup'))}finally{$n.Dispose()};Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Eq $script:Calls.Count 0;Assert-Paths SD current}}
Case 'SINGLE_CR_ROLLBACK_SUCCESS' {Fixture {
    New-Setup NORMAL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 0
    $n=Native CR $stamp $saved;try{[void][IO.Directory]::CreateDirectory($n.PathFor('current'));[IO.File]::WriteAllText((Join-Path ($n.PathFor('current')) 'sentinel.txt'),'new CR');$old=$n.Id('backup');$new=$n.Id('current');Eq (Act SELECT CR $saved) 0;$env:RESETSTAMP=$saved;Eq (Invoke-SingleCritical CR_ROLLBACK $saved) 0;Assert-Restored;Eq $n.Id('current') $old;Eq $n.Id('preserved') $new;Eq $n.Id('backup') 'ABSENT';Eq ([IO.File]::ReadAllText((Join-Path ($n.PathFor('current')) 'sentinel.txt'))) CR}finally{$n.Dispose()}
}}
Case 'SINGLE_CR_ROLLBACK_NO_SELECTION' {Fixture {New-Setup NORMAL;$env:RESETSTAMP=$saved;Eq (Invoke-SingleCritical CR_ROLLBACK $saved) 10;Eq $script:Calls.Count 0;Assert-Paths CR current}}
Case 'SINGLE_STAMP_MISMATCH' {Fixture {New-Setup NORMAL;Refused {Invoke-SingleCritical ADV_RESET $saved};Eq $script:Calls.Count 0}}
function Observe-SingleStopped {& $script:ObserveBody 1000}
Case 'SINGLE_SCM_PROBE_NO_CACHE_MOVE' {Fixture {New-Setup NORMAL;Eq (Invoke-SingleCritical SCM_PROBE $stamp) 0;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Assert-Journal 'SESSION SERVICES_VERIFIED';Eq (@(Get-ChildItem -LiteralPath $script:Backups -File).Count) 0}}
Case 'SINGLE_SCM_PROBE_REACTIVATED' {Fixture {New-Setup PROBE_REACTIVATE;Eq (Invoke-SingleCritical SCM_PROBE $stamp) 10;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Eq (@(Get-ChildItem -LiteralPath $script:Backups -File).Count) 0}}
# Reject cache planning in a probe; retain it for mutation modes.
$script:PlanBody=(Get-Command Assert-SingleCachePlan).ScriptBlock
function Assert-SingleCachePlan([string]$Mode,[string]$Stamp){throw 'Fixture cache ACL refused'}
Case 'SINGLE_PROBE_INDEPENDENT_OF_CACHE_ACL' {Fixture {New-Setup NORMAL;Eq (Invoke-SingleCritical SCM_PROBE $stamp) 0;Assert-Restored;Assert-Paths SD current;Assert-Paths CR current;Eq ($script:Calls -join ',') 'STOP wuauserv,STOP cryptsvc,START cryptsvc,START wuauserv'}}
Case 'SINGLE_ADV_CACHE_ACL_STILL_BLOCKS' {Fixture {New-Setup NORMAL;Eq (Invoke-SingleCritical ADV_RESET $stamp) 10;Eq $script:Calls.Count 0;Assert-Paths SD current;Assert-Paths CR current}}
Case 'SINGLE_ROLLBACK_CACHE_ACL_STILL_BLOCKS' {Fixture {New-Setup NORMAL;Eq (Invoke-SingleCritical CR_ROLLBACK $stamp) 10;Eq $script:Calls.Count 0;Assert-Paths CR current}}
# Exercise exact adaptive native wait logic with real time, no actual services.
$script:Samples=@();$script:SampleIndex=0
function Get-SingleService([string]$Name){if($script:SampleIndex -ge $script:Samples.Count){$i=$script:Samples.Count-1}else{$i=$script:SampleIndex};$script:SampleIndex++;$state=$script:Samples[$i];if($state -eq 0){throw 'Fixture query error'};[pscustomobject]@{State=$state;Accepted=1;Pid=0;CheckPoint=0;WaitHint=0}}
Case 'SINGLE_WAIT_STABLE' {$script:Samples=@(3,1,1,1);$script:SampleIndex=0;& $script:WaitBody cryptsvc 1;if($script:SampleIndex -lt 4){throw 'Insufficient stable samples'}}
Case 'SINGLE_WAIT_TARGET_LOST' {$script:Samples=@(3,1,4);$script:SampleIndex=0;Refused {& $script:WaitBody cryptsvc 1}}
Case 'SINGLE_WAIT_QUERY_ERROR' {$script:Samples=@(3,0);$script:SampleIndex=0;Refused {& $script:WaitBody cryptsvc 1}}
Case 'SINGLE_WAIT_START_STABLE' {$script:Samples=@(2,4,4,4);$script:SampleIndex=0;& $script:WaitBody cryptsvc 4;if($script:SampleIndex -lt 4){throw 'Insufficient stable samples'}}
Case 'SINGLE_WAIT_OPPOSITE_NO_PROGRESS' {$script:Samples=@(4);$script:SampleIndex=0;$reason='';try{& $script:WaitBody cryptsvc 1}catch{$reason=$_.Exception.Message};if($reason -notlike 'SCM NO_PROGRESS*'){throw ('Unexpected wait result: '+$reason)}}
Case 'SINGLE_WAIT_PENDING_STALLED' {$script:Samples=@(3);$script:SampleIndex=0;$reason='';try{& $script:WaitBody cryptsvc 1}catch{$reason=$_.Exception.Message};if($reason -notlike 'SCM NO_PROGRESS*'){throw ('Unexpected wait result: '+$reason)}}
"TOTAL=$script:pass PASS=$script:pass FAIL=$script:fail"
if($script:fail){exit 1};exit 0
