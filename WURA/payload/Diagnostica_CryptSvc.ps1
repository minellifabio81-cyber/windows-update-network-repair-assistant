# Read-only diagnostic snapshot. No repair, service control, registry modification or update search.
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if($env:OS -ne 'Windows_NT'){throw 'Windows required'}
function Section([string]$Name,[scriptblock]$Body){
    "--- $Name ---"
    try{& $Body}catch{"UNAVAILABLE: $($_.Exception.Message)"}
}
Section 'OS and disk' {
    Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime | Format-List | Out-String -Width 180
    Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='"+$env:SystemDrive+"'") -ErrorAction Stop | Select-Object DeviceID,FileSystem,FreeSpace,Size | Format-List | Out-String -Width 180
}
Section 'SCM current state' {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='bits' OR Name='wuauserv' OR Name='cryptsvc'" -ErrorAction Stop | Select-Object Name,DisplayName,State,StartMode,ProcessId,ExitCode | Format-Table -AutoSize | Out-String -Width 180
}
Section 'CryptSvc dependent services' {
    $s=Get-Service -Name cryptsvc -ErrorAction Stop
    $s.DependentServices | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 180
    $s.ServicesDependedOn | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 180
}
$sc=Join-Path $env:SystemRoot 'System32\sc.exe'
foreach($operation in 'queryex','qc','qtriggerinfo','qfailure','enumdepend'){
    Section "SC $operation cryptsvc" {& $sc $operation cryptsvc 2>&1 | ForEach-Object{[string]$_};"SC_RC=$LASTEXITCODE"}
}
Section 'Reboot evidence (read only)' {
    foreach($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){
        "$key exists=$(Test-Path -LiteralPath $key -ErrorAction Stop)"
    }
    $k=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    foreach($n in 'PendingFileRenameOperations','PendingFileRenameOperations2'){
        if($k.GetValueNames() -notcontains $n){"$n ABSENT";continue}
        $v=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind=$k.GetValueKind($n)
        "$n Kind=$kind Slots=$(@($v).Count)"
        if($kind -ne [Microsoft.Win32.RegistryValueKind]::MultiString){'UNKNOWN value type';continue}
        foreach($row in @($v)){"[$row]"}
    }
}
'PRECHECK_END (diagnostic evidence only; not permission to reset)'
