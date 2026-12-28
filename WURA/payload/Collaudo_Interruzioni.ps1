param([ValidateSet('Controller','Worker')][string]$Mode='Controller',[string]$Name,[ValidateSet('PLAN','SAVE_INTENT','FIRST_MOVE','RESTORE_INTENT','SECOND_MOVE','COMMIT')][string]$Checkpoint='PLAN')
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -eq 'Windows_NT'){
    if($PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Non elevato obbligatorio'}
}
# Exact fixture loader from the integrated transaction suite. Never run its cases or production entrypoint.
$fixtureFile=Join-Path $PSScriptRoot 'Collaudo_Transazioni.ps1'
if((Get-FileHash -LiteralPath $fixtureFile -Algorithm SHA256).Hash -cne '06EFB504CB3861A7BF60E807CC597077726D43C545A4F73A25591C1884E9BCB0'){throw 'Fixture loader hash'}
$fixtureText=[IO.File]::ReadAllText($fixtureFile)
$cut=$fixtureText.IndexOf("`n"+'$stamp=')
if($cut -lt 0){throw 'Fixture loader boundary'}
$labRoot=$PSScriptRoot
. ([scriptblock]::Create($fixtureText.Substring(0,$cut).Replace('$PSScriptRoot','$labRoot'))) -Bat (Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat')
$stamp='20261207_100000_1';$saved='20261207_100001_2'
function Set-FixtureContext([string]$FixtureName){
    if($FixtureName -cnotmatch '\AWURA_Standalone_Fixture_[0-9a-f]{32}\z'){throw 'Fixture name invalid'}
    $env:WURA_STANDALONE_FIXTURE_NAME=$FixtureName
    $script:FixtureRoot=Join-Path ([IO.Path]::GetTempPath()) $FixtureName
    $script:SecureRoot=Join-Path $script:FixtureRoot 'Protected';$script:Session='1_2_3_4'
    $script:Backups=Join-Path $script:SecureRoot 'Session_1_2_3_4/Backups';$script:Work=Join-Path $script:SecureRoot 'Session_1_2_3_4/Work'
    $script:Journal=Join-Path $script:Backups ('Rollback_SD_'+$saved+'.txt')
    $script:Ready=Join-Path $script:Work 'checkpoint.txt'
    $script:GuardCount=0
    $env:CACHE_ADVANCED='NO'
}
function Suspend-At([string]$Point){
    if($Checkpoint -cne $Point){return}
    # Durable readiness marker. Parent terminates only this test process; no Windows services.
    $f=[IO.File]::Open($script:Ready,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$bytes=[Text.Encoding]::ASCII.GetBytes($Point);$f.Write($bytes,0,$bytes.Length);$f.Flush($true)}finally{$f.Dispose()}
    Start-Sleep -Seconds 120
    throw 'Controller did not terminate worker at checkpoint'
}
if($Mode -eq 'Worker'){
    Set-FixtureContext $Name
    Assert-ProtectedPath $script:Backups $true;Assert-ProtectedPath $script:Work $true
    $n=Native SD $stamp $saved
    try{
        $script:Rows=Read-StrictLines $script:Journal
        $r=Parse-SwapRecord $script:Rows '1_2_3_4' SD $saved
        if($r.Status -cne 'PENDING' -or $script:Rows[-1] -cne 'PLAN' -or $r.Parent -cne $n.RootIdentity -or (Get-SwapState $n $r.CurrentId $r.BackupId) -cne 'READY'){throw 'Invalid fixture plan'}
        Suspend-At PLAN
        $guard={ $script:GuardCount++;if($script:GuardCount -eq 3){Suspend-At FIRST_MOVE};if($script:GuardCount -eq 6){Suspend-At SECOND_MOVE} }
        $write={param($event) Add-ProtectedEvent $script:Journal $event $script:Rows;$script:Rows+= $event; if($event -in @('SAVE_INTENT','RESTORE_INTENT','COMMIT')){Suspend-At $event} }
        $null=Invoke-VerifiedSwap $n $r.CurrentId $r.BackupId $guard $write
        throw 'Checkpoint not reached'
    }finally{$n.Dispose()}
}
$cases=@(
    @{Point='PLAN';State='READY';Last='PLAN';Status='PENDING'},
    @{Point='SAVE_INTENT';State='READY';Last='SAVE_INTENT';Status='PENDING'},
    @{Point='FIRST_MOVE';State='SAVED';Last='SAVE_INTENT';Status='PENDING'},
    @{Point='RESTORE_INTENT';State='SAVED';Last='RESTORE_INTENT';Status='PENDING'},
    @{Point='SECOND_MOVE';State='RESTORED';Last='RESTORE_INTENT';Status='PENDING'},
    @{Point='COMMIT';State='RESTORED';Last='COMMIT';Status='COMMITTED'}
)
$pass=0;$fail=0
foreach($case in $cases){
    $proc=$null;$native=$null;$started=$false
    try{
        $name='WURA_Standalone_Fixture_'+[Guid]::NewGuid().ToString('N');Set-FixtureContext $name
        if([IO.Directory]::Exists($script:FixtureRoot) -or [IO.File]::Exists($script:FixtureRoot)){throw 'Fixture collision'}
        [void][IO.Directory]::CreateDirectory((Join-Path $script:FixtureRoot 'FakeWindows/System32'))
        [void][IO.Directory]::CreateDirectory($script:Backups);[void][IO.Directory]::CreateDirectory($script:Work)
        $native=Native SD $stamp $saved
        [void][IO.Directory]::CreateDirectory($native.PathFor('current'));[void][IO.Directory]::CreateDirectory($native.PathFor('backup'))
        [IO.File]::WriteAllText((Join-Path $native.PathFor('current') 'current.txt'),'CURRENT')
        [IO.File]::WriteAllText((Join-Path $native.PathFor('backup') 'backup.txt'),'BACKUP')
        $c=$native.Id('current');$b=$native.Id('backup');$parent=$native.RootIdentity
        $rows=@('WURA_ROLLBACK_V1','SESSION=1_2_3_4','TAG=SD',('STAMP='+$saved),'SOURCE_KIND=CACHE','SOURCE_SESSION=1_2_3_4',('SOURCE_STAMP='+$stamp),('PARENT='+$parent),('CURRENT='+$c),('BACKUP='+$b),'PLAN')
        New-ProtectedRecord $script:Journal $rows
        $native.Dispose();$native=$null
        $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=(Get-Process -Id $PID).Path
        if($PSCommandPath -match '["\r\n]'){throw 'Script path unsafe'}
        $si.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Mode Worker -Name '+$name+' -Checkpoint '+$case.Point
        $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
        $proc=[Diagnostics.Process]::new();$proc.StartInfo=$si
        $started=$proc.Start();if(-not $started){throw 'Worker start failed'}
        $o=$proc.StandardOutput.ReadToEndAsync();$e=$proc.StandardError.ReadToEndAsync()
        $timer=[Diagnostics.Stopwatch]::StartNew();$seen=$false
        while($timer.Elapsed.TotalSeconds -lt 90){
            if($proc.HasExited){throw ('Worker exited before kill: '+$e.GetAwaiter().GetResult()+' '+$o.GetAwaiter().GetResult())}
            if([IO.File]::Exists($script:Ready)){
                try{$seen=([IO.File]::ReadAllText($script:Ready) -ceq $case.Point)}catch{$seen=$false}
                if($seen){break}
            }
            Start-Sleep -Milliseconds 100
        }
        if(-not $seen){throw 'Worker checkpoint timeout'}
        $proc.Kill();if(-not $proc.WaitForExit(10000)){throw 'Worker did not terminate'}
        # Reopen the objects after child termination, never repair or auto-complete a pending transaction.
        $native=Native SD $stamp $saved
        $actualRows=Read-StrictLines $script:Journal;$r=Parse-SwapRecord $actualRows '1_2_3_4' SD $saved
        $state=Get-SwapState $native $c $b
        if($r.Parent -cne $parent -or $native.RootIdentity -cne $parent -or $r.CurrentId -cne $c -or $r.BackupId -cne $b -or $state -cne $case.State -or $actualRows[-1] -cne $case.Last -or $r.Status -cne $case.Status){throw "State=$state Journal=$($r.Status) Last=$($actualRows[-1])"}
        $currentRole=if($state -ceq 'READY'){'current'}else{'preserved'}
        $backupRole=if($state -ceq 'RESTORED'){'current'}else{'backup'}
        if([IO.File]::ReadAllText((Join-Path $native.PathFor($currentRole) 'current.txt')) -cne 'CURRENT' -or [IO.File]::ReadAllText((Join-Path $native.PathFor($backupRole) 'backup.txt')) -cne 'BACKUP'){throw 'Fixture content mismatch'}
        $pass++;"PASS KILL_$($case.Point) State=$state Journal=$($r.Status) Fixture=$script:FixtureRoot"
    }catch{$fail++;"FAIL KILL_$($case.Point) | $($_.Exception.Message) | Fixture=$script:FixtureRoot"}
    finally{if($null -ne $native){$native.Dispose()};if($null -ne $proc){if($started -and -not $proc.HasExited){$proc.Kill();$null=$proc.WaitForExit(10000)};$proc.Dispose()};Remove-Item Env:WURA_STANDALONE_FIXTURE_NAME -ErrorAction SilentlyContinue}
}
"TOTAL=6 PASS=$pass FAIL=$fail"
if($fail -ne 0){exit 1};exit 0
