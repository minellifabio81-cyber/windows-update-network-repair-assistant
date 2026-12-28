# No child process inside this module. All external observations are fail-closed.
function Get-SingleService([string]$Name) { [WuraScm]::Query($Name) }
function Send-SingleStop([string]$Name) { [WuraScm]::Stop($Name) }
function Send-SingleStart([string]$Name) { [WuraScm]::Start($Name) }
function Wait-SingleService([string]$Name,[int]$Target) {
    if($Name -cnotin @('bits','wuauserv','cryptsvc') -or $Target -notin @(1,4)){throw 'Invalid wait target'}
    $timer=[Diagnostics.Stopwatch]::StartNew();$last='';$lastState=0;$lastCP=-1;$progress=0;$stableFrom=-1
    while($timer.ElapsedMilliseconds -lt 90000){
        $s=Get-SingleService $Name;$ms=$timer.ElapsedMilliseconds
        $key=('{0}/{1}/{2}/{3}' -f $s.State,$s.Pid,$s.CheckPoint,$s.WaitHint)
        if($key -cne $last){Write-Host ('[SCM WAIT] '+$Name+' Target='+$Target+' State='+$s.State+' PID='+$s.Pid+' CP='+$s.CheckPoint+' WH='+$s.WaitHint+' ElapsedMs='+$ms);$last=$key}
        if($ms -ge 90000){break}
        if($s.State -eq $Target){
            if($stableFrom -lt 0){$stableFrom=$ms}
            if($ms-$stableFrom -ge 500){return}
        }elseif($stableFrom -ge 0){throw ('SCM TARGET_LOST '+$Name)}
        if($s.State -ne $lastState -or $s.CheckPoint -gt $lastCP){$progress=$ms;$lastState=$s.State;$lastCP=$s.CheckPoint}
        $pending=$s.State -in @(2,3,5,6)
        $limit=if($pending){[Math]::Min(60000,[Math]::Max(10000,[long]$s.WaitHint))}else{5000}
        if($s.State -ne $Target -and $ms-$progress -ge $limit){throw ('SCM NO_PROGRESS '+$Name+' state='+$s.State)}
        Start-Sleep -Milliseconds 250
    }
    throw ('SCM TIMEOUT '+$Name)
}
function Write-SingleJournal([string]$Target,[string]$Event,$Original) {
    Assert-Token $Target 'SESSION|bits|wuauserv|cryptsvc|SD|CR'
    Assert-Token $Event 'STOP_INTENT|STOP_VERIFIED|RESTORE_INTENT|RESTORE_VERIFIED|SERVICES_VERIFIED|RENAME_INTENT|RENAME_VERIFIED|RENAME_NOT_MOVED|ROLLBACK_INTENT|ROLLBACK_VERIFIED'
    $path=Join-Path (Join-Path (Join-Path $script:SecureRoot ('Session_'+$script:Session)) 'Logs') 'MutationJournal.txt'
    if($path -ine $env:MUTATION_JOURNAL){throw 'Mutation journal path mismatch'}
    Assert-ProtectedPath ([IO.Path]::GetDirectoryName($path)) $true
    $a=[IO.File]::GetAttributes($path);if($a -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)){throw 'Unsafe mutation journal'}
    $line=[DateTime]::UtcNow.ToString('o')+' '+$Target+' '+$Event+' Stamp='+$env:RESETSTAMP
    foreach($pair in @(@('InitialBITS','bits'),@('InitialWU','wuauserv'),@('InitialCrypt','cryptsvc'))){$line+=' '+$pair[0]+'='+$(if($Original[$pair[1]] -eq 4){'YES'}else{'NO'})}
    $line+=' CacheBITS=UNKNOWN CacheWU=UNKNOWN'+"`r`n"
    $b=[Text.Encoding]::ASCII.GetBytes($line)
    # Open, never create a new journal if the session record vanished.
    $f=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{[void]$f.Seek(0,[IO.SeekOrigin]::End);$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}
}
function Invoke-SingleCacheAction([string]$Action,[string]$Tag,[string]$Stamp){
    $script:TransactionStarted=$false
    try{return [int](Invoke-ProductionAction $Action $Tag $Stamp)}catch{
        Write-Host ('[SINGLE CACHE] '+$_.Exception.Message);return 2
    }
}
function Assert-SingleCachePlan([string]$Mode,[string]$Stamp){
    Assert-Token $Stamp $script:StampPattern
    $tags=if($Mode -ceq 'ADV_RESET'){@('SD','CR')}else{@('CR')}
    foreach($tag in $tags){
        $n=[WuraCacheIdentity]::new($tag,$Stamp,$Stamp)
        try{
            if($n.Id('current') -ceq 'ABSENT' -or $n.Id('backup') -cne 'ABSENT' -or $n.Id('preserved') -cne 'ABSENT'){throw ('Missing current or occupied destination: '+$tag)}
            Assert-CacheRootAcl ($n.PathFor('current'))
        }finally{$n.Dispose()}
    }
    if($Mode -ceq 'CR_ROLLBACK'){
        $sel=Join-Path $script:Work ('RollbackSelection_'+$Stamp+'.txt');Assert-ProtectedPath $sel $false
        $s=Read-StrictLines $sel
        if($s.Count -ne 7 -or $s[0] -cne 'WURA_SELECTION_V1' -or $s[3] -cne 'CR'){throw 'Invalid selection'}
        $r=Read-VerifiedSource $s[1] $s[2] $s[3] $s[4]
        if($r.Parent -cne $s[5] -or $r.Id -cne $s[6]){throw 'Selection changed'}
        $n=[WuraCacheIdentity]::new('CR',$r.Stamp,$Stamp,($r.Kind -ceq 'PRESERVED'))
        try{if($n.RootIdentity -cne $r.Parent -or $n.Id('backup') -cne $r.Id -or (Get-SwapState $n ($n.Id('current')) $r.Id) -cne 'READY'){throw 'Rollback preflight mismatch'};Assert-CacheRootAcl ($n.PathFor('backup'))}finally{$n.Dispose()}
    }
}
function Observe-SingleStopped([int]$Milliseconds=20000){
    if($Milliseconds -lt 500 -or $Milliseconds -gt 20000){throw 'Invalid probe duration'}
    $timer=[Diagnostics.Stopwatch]::StartNew();$samples=0
    while($timer.ElapsedMilliseconds -lt $Milliseconds){
        Assert-ProductionGate 'ADV' 6>$null
        $samples++
        Start-Sleep -Milliseconds 250
    }
    Assert-ProductionGate 'ADV'
    Write-Host ('[SCM PROBE] All stopped throughout sampled interval; Samples='+($samples+1)+' HostPID='+$PID)
}
# Return 0=completed, 10=blocked or verified no net cache mutation, 20=uncertain.
# Other exits are NOT safe results and must retain the session lock.
function Invoke-SingleCritical([string]$Mode,[string]$Stamp){
    Assert-Token $Mode 'ADV_RESET|CR_ROLLBACK|SCM_PROBE'
    Assert-Token $Stamp $script:StampPattern
    if($env:RESETSTAMP -cne $Stamp){throw 'Session stamp mismatch'}
    $script:SingleProcessActive=$true;$env:CACHE_ADVANCED='YES'
    $original=@{};$stopIntents=@{};$captureComplete=$false;$journalHealthy=$true;$restoreOK=$true;$result=10
    try{
        Assert-ProductionGate 'ADV' $true
        if($Mode -cne 'SCM_PROBE'){Assert-SingleCachePlan $Mode $Stamp}
        foreach($name in @('bits','wuauserv','cryptsvc')){
            $s=Get-SingleService $name
            if($s.State -notin @(1,4)){throw ('Initial state transitional: '+$name)}
            $original[$name]=[int]$s.State
        }
        $captureComplete=$true
        Write-Host ('[SCM INITIAL] bits='+$original.bits+' wuauserv='+$original.wuauserv+' cryptsvc='+$original.cryptsvc+' HostPID='+$PID)
        foreach($name in @('bits','wuauserv','cryptsvc')){
            Assert-ProductionGate 'ADV' $true
            $s=Get-SingleService $name
            if($s.State -ne $original[$name]){throw ('Initial service state changed: '+$name)}
            if($s.State -eq 4){
                if(($s.Accepted -band 1) -eq 0){throw ('Service does not accept STOP: '+$name)}
                try{Write-SingleJournal $name STOP_INTENT $original}catch{$journalHealthy=$false;throw}
                $stopIntents[$name]=$true
                Send-SingleStop $name
                Wait-SingleService $name 1
                try{Write-SingleJournal $name STOP_VERIFIED $original}catch{$journalHealthy=$false;throw}
            }else{Wait-SingleService $name 1}
        }
        Assert-ProductionGate 'ADV'
        if($Mode -ceq 'SCM_PROBE'){
            Observe-SingleStopped
            $result=0
        }elseif($Mode -ceq 'CR_ROLLBACK'){
            $result=20
            $rc=Invoke-SingleCacheAction SWAP CR $Stamp
            if($rc -eq 0){$result=0}elseif($rc -eq 1){$result=10}
        }else{
            $result=20
            try{Write-SingleJournal SD RENAME_INTENT $original}catch{$journalHealthy=$false;throw}
            $sd=Invoke-SingleCacheAction RENAME SD $Stamp
            if($sd -eq 1){Write-SingleJournal SD RENAME_NOT_MOVED $original;$result=10}
            elseif($sd -eq 0){
                Write-SingleJournal SD RENAME_VERIFIED $original
                Write-SingleJournal CR RENAME_INTENT $original
                $cr=Invoke-SingleCacheAction RENAME CR $Stamp
                if($cr -eq 0){Write-SingleJournal CR RENAME_VERIFIED $original;$result=0}
                elseif($cr -eq 1){
                    Write-SingleJournal CR RENAME_NOT_MOVED $original
                    Assert-ProductionGate 'ADV'
                    Write-SingleJournal SD ROLLBACK_INTENT $original
                    if((Invoke-SingleCacheAction COMPENSATE SD $Stamp) -eq 0){Write-SingleJournal SD ROLLBACK_VERIFIED $original;$result=10}
                }
            }
        }
    }catch{Write-Host ('[SINGLE CRITICAL] '+$_.Exception.Message)}
    finally{
        if($captureComplete){
            foreach($name in @('cryptsvc','bits','wuauserv')){
                try{
                    $s=Get-SingleService $name
                    if($original[$name] -eq 4 -and $stopIntents.ContainsKey($name)){
                        if($s.State -eq 3){Wait-SingleService $name 1;$s=Get-SingleService $name}
                        if($s.State -eq 1){
                            # Recovery takes precedence over a journal append failure.
                            try{Write-SingleJournal $name RESTORE_INTENT $original}catch{$journalHealthy=$false;Write-Host ('[SCM RESTORE JOURNAL] '+$_.Exception.Message)}
                            Send-SingleStart $name;Wait-SingleService $name 4
                            try{Write-SingleJournal $name RESTORE_VERIFIED $original}catch{$journalHealthy=$false;Write-Host ('[SCM RESTORE JOURNAL] '+$_.Exception.Message)}
                        }else{Wait-SingleService $name 4}
                    }elseif($s.State -ne $original[$name]){throw 'Untouched service state changed; no new control sent'}else{Wait-SingleService $name $original[$name]}
                }catch{$restoreOK=$false;Write-Host ('[SCM RESTORE] '+$name+' '+$_.Exception.Message)}
            }
            foreach($name in @('cryptsvc','bits','wuauserv')){try{if((Get-SingleService $name).State -ne $original[$name]){throw 'State mismatch'}}catch{$restoreOK=$false;Write-Host ('[SCM FINAL] '+$name+' '+$_.Exception.Message)}}
            if($restoreOK){try{Write-SingleJournal SESSION SERVICES_VERIFIED $original}catch{$journalHealthy=$false;Write-Host ('[SCM FINAL JOURNAL] '+$_.Exception.Message)}}
        }
        $script:SingleProcessActive=$false
    }
    if(-not $restoreOK -or -not $journalHealthy){$result=20}
    Write-Host ('[SINGLE RESULT] RC='+$result+' RestoreVerified='+$restoreOK+' JournalHealthy='+$journalHealthy+' HostPID='+$PID)
    return $result
}
