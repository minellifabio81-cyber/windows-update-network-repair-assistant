# Cross-platform tests of exact inline production decisions. No native Windows call/UAC.
param([string]$Bat=(Join-Path (Split-Path $PSScriptRoot -Parent) 'payload/WURA_Standalone_RC15.bat'))
$ErrorActionPreference='Stop'
$s=[IO.File]::ReadAllText($Bat,[Text.Encoding]::ASCII)
$m=[regex]::Matches($s,'(?m)-Command "([^"\r\n]*)"(?:[ >\r]|$)') | Where-Object {$_.Groups[1].Value -match 'function Test-WuraHost\('}
if(@($m).Count -ne 1){throw 'Missing unique host command'}
$code=$m.Groups[1].Value
$uacCall = '$child=[Diagnostics.Process]::Start($si)'
$uacOffset = $s.IndexOf($uacCall, [StringComparison]::Ordinal)
$uacStart = $s.IndexOf("`r`n:WURA_UAC_REQUEST`r`n", [StringComparison]::Ordinal)
$uacEnd = $s.IndexOf('set "WURA_UAC_RC=', [StringComparison]::Ordinal)
if ($uacStart -lt 0 -or $uacEnd -le $uacStart) { throw 'Missing UAC request block' }
$uacBlock = $s.Substring($uacStart, $uacEnd - $uacStart)
$t=$null;$e=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$t,[ref]$e)
if($e.Count){throw ($e|Out-String)}
foreach($name in 'Test-WuraHost','Test-WuraPathText'){
 $fn=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
 if($fn.Count -ne 1){throw ('Missing function '+$name)}
 . ([scriptblock]::Create($fn[0].Extent.Text))
}
$script:pass=0
function Check([string]$name,[scriptblock]$body){& $body;$script:pass++;Write-Output "PASS $name"}
function Reject([scriptblock]$body){$blocked=$false;try{& $body|Out-Null}catch{$blocked=$true};if(!$blocked){throw 'Unexpected acceptance'}}
function HostCase($build='19045',$product='Client',$osMajor=10,$platform='Win32NT',$edition='Desktop',$psMajor=5,$psMinor=1,$os64=$true,$process64=$true,$arch=@(9)){
 Test-WuraHost $platform $edition $psMajor $psMinor $os64 $process64 $product $osMajor $build $arch
}
Check 'WIN10_19045' {if((HostCase)-ne 19045){throw 'bad build'}}
Check 'WIN10_19041' {if((HostCase -build '19041')-ne 19041){throw 'bad build'}}
Check 'WIN11_22000' {if((HostCase -build '22000')-ne 22000){throw 'bad build'}}
Check 'WIN11_26300' {if((HostCase -build '26300')-ne 26300){throw 'bad build'}}
Check 'MULTI_AMD64' {if((HostCase -arch @(9,9))-ne 19045){throw 'bad build'}}
foreach($v in @('', 'UNKNOWN','0','19040','19046','21999','100000','019045','19045x','19045 ','-19045','1+19044')){Check "BAD_BUILD_$v" {Reject {HostCase -build $v}}}
Check 'NULL_BUILD' {Reject {HostCase -build $null}}
Check 'NUMERIC_BUILD_NOT_REG_STRING' {Reject {HostCase -build 19045}}
Check 'SERVER' {Reject {HostCase -product 'Server'}}
Check 'SERVER_CORE' {Reject {HostCase -product 'Server Core'}}
Check 'UNKNOWN_PRODUCT' {Reject {HostCase -product ''}}
Check 'OS_MAJOR' {Reject {HostCase -osMajor 6}}
Check 'LINUX' {Reject {HostCase -platform 'Unix'}}
Check 'PWSH_CORE' {Reject {HostCase -edition 'Core'}}
Check 'PS4' {Reject {HostCase -psMajor 4}}
Check 'PS50' {Reject {HostCase -psMinor 0}}
Check 'OS_X86' {Reject {HostCase -os64 $false}}
Check 'WOW64_PROCESS' {Reject {HostCase -process64 $false}}
Check 'ARM64' {Reject {HostCase -arch @(12)}}
Check 'X86' {Reject {HostCase -arch @(0)}}
Check 'NO_PROCESSORS' {Reject {HostCase -arch @()}}
Check 'NULL_ARCH' {Reject {HostCase -arch @($null)}}
Check 'MIXED_ARCH' {Reject {HostCase -arch @(9,12)}}
Check 'PATH_SPACE' {Test-WuraPathText 'C:\WURA Lab\WURA.bat'}
Check 'PATH_CASE' {Test-WuraPathText 'd:\LAB\WURA.BAT'}
foreach($v in @('\\server\share\WURA.bat','C:WURA.bat','WURA.bat','C:\temp\WURA.cmd','C:\a%TEMP%\WURA.bat','C:\a!x\WURA.bat','C:\a&b\WURA.bat','C:\a^b\WURA.bat','C:\a(1)\WURA.bat','C:\a"b\WURA.bat')){Check "BAD_PATH_$v" {Reject {Test-WuraPathText $v}}}
Check 'PATH_ADS' {Reject {Test-WuraPathText 'C:\normal.bat:alternate.bat'}}
Check 'PATH_CONTROL' {Reject {Test-WuraPathText ("C:\test"+[char]9+'x\WURA.bat')}}
Check 'PREFLIGHT_ONLY_BEFORE_UAC' {if($s.IndexOf('READ_ONLY_PREFLIGHT_PASS') -lt 0 -or $s.IndexOf('READ_ONLY_PREFLIGHT_PASS') -ge $s.IndexOf('fltmc.exe')){throw 'Preflight-only dispatch ordering'}}
Check 'PREFLIGHT_BEFORE_ELEVATION' {if($uacOffset -lt $uacStart -or $uacOffset -ge $uacEnd -or $m.Index -ge $uacOffset){throw 'Wrong ordering'}}
Check 'PREFLIGHT_BEFORE_WORKSPACE' {if($s.IndexOf('function Test-WuraHost(') -ge $s.IndexOf('call :InitSecureWorkspace')){throw 'Wrong ordering'}}
Check 'NO_UNKNOWN_FAMILY_FALLBACK' {if($s -notmatch 'set "WINFAMILY=!WURA_HOST_FAMILY!"' -or $s -match 'set "WINFAMILY=Windows 10"'){throw 'Family fallback'}}
Check 'EXPLICIT_SYSTEM_CMD' {
    $expected = @(
        'GetFolderPath(''System'')'
        '$si.FileName=Join-Path $sys ''cmd.exe'''
        '$launchArgs=''/d /v:off /s /c '''
        '$si.Arguments=$launchArgs'
        '$si.UseShellExecute=$true'
        '$si.Verb=''runas'''
        $uacCall
    )
    foreach ($fragment in $expected) {
        if (!$uacBlock.Contains($fragment)) { throw "UAC launch contract missing: $fragment" }
    }
}
Write-Output "TOTAL=$script:pass PASS=$script:pass FAIL=0"
