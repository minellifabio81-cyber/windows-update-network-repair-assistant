# Cross-platform tests of the exact archive-reader functions from the lab bootstrap.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
$source=Join-Path $PSScriptRoot 'Run-WindowsDeploymentLab.ps1'
$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if($errors.Count){throw ($errors -join ';')}
foreach($name in @('Get-NraByteHash','Assert-NraZipName','Read-NraVerifiedZip')){
 $defs=@($ast.FindAll({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false));if($defs.Count -ne 1){throw 'Missing unique bootstrap function'};. ([scriptblock]::Create($defs[0].Extent.Text))
}
Add-Type -AssemblyName System.IO.Compression

$nativeModule=Import-Module (Join-Path $root 'Integration/BoundedNativeCapture.psm1') -Force -PassThru
function Invoke-FixtureChild([string]$Encoded){
 $exe=if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'}else{Join-Path $PSHOME 'pwsh'}
 $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$exe;$si.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$Encoded
 $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
 $o=[IO.MemoryStream]::new();$e=[IO.MemoryStream]::new()
 try{
  $r=& $nativeModule {param($si,$o,$e) Invoke-BoundedNativeProcess -StartInfo $si -Stdout $o -Stderr $e -MaxBytes 65536 -TimeoutSeconds 20} $si $o $e
  [pscustomobject]@{RC=$r.ExitCode;Out=[Text.Encoding]::ASCII.GetString($o.ToArray());ErrBytes=$r.StderrBytes;ErrBase64=[Convert]::ToBase64String($e.ToArray())}
 }finally{$o.Dispose();$e.Dispose()}
}
function Assert-FixtureChild($Result,[int]$ExpectedRc,[string]$ExpectedMarker){
 if($Result.ErrBytes -ne 0){throw ('Child stderr bytes='+$Result.ErrBytes+' base64='+$Result.ErrBase64)}
 if($Result.RC -ne $ExpectedRc -or $Result.Out.Trim() -cne $ExpectedMarker){throw ('Child result mismatch RC='+$Result.RC+' stdout='+$Result.Out)}
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('NRADeploymentFixture_'+[guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($dir)
$script:pass=0;$script:fail=0
function Check($name,[scriptblock]$body){try{& $body;$script:pass++;Write-Output ('PASS '+$name)}catch{$script:fail++;Write-Output ('FAIL '+$name+' '+$_.Exception.Message)}}
function Denied([scriptblock]$body,[string]$pattern){$e=$null;try{& $body|Out-Null}catch{$e=$_};if($null -eq $e -or $e.Exception.Message -notlike $pattern){throw ('Expected '+$pattern+' observed '+$e)}}
function Entry([string]$Name,[string]$Text='x',[int]$Attr=0){[pscustomobject]@{Name=$Name;Bytes=[Text.Encoding]::UTF8.GetBytes($Text);Attr=$Attr}}
function Payload {foreach($n in @('README.txt','AVVIA_DIAGNOSTICA_RETE.cmd','Integration/PackageIntegrity.psm1','Tests/Run-WindowsDeploymentLab.ps1','Tests/Run-WindowsSessionGuardLab.ps1','Network/NetworkRepair_ReadOnly.ps1')){Entry $n}}
function Manifest($entries){($entries|ForEach-Object{(Get-NraByteHash $_.Bytes)+'  '+$_.Name}) -join "`n"}
function Archive($entries,[string]$manifest){
 $p=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.zip');$f=[IO.File]::Open($p,[IO.FileMode]::CreateNew);$z=[IO.Compression.ZipArchive]::new($f,[IO.Compression.ZipArchiveMode]::Create,$false)
 try{foreach($v in @($entries)+@(Entry 'SHA256SUMS.txt' $manifest)){$e=$z.CreateEntry($v.Name);$e.ExternalAttributes=$v.Attr;$s=$e.Open();try{$s.Write($v.Bytes,0,$v.Bytes.Length)}finally{$s.Dispose()}}}finally{$z.Dispose()};return $p
}
function ReadFixture($p){Read-NraVerifiedZip $p (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}
try{
 $base=@(Payload);$valid=Archive $base (Manifest $base)
 Check valid {$r=ReadFixture $valid;if($r.Count -ne 7 -or $r['README.txt'].Bytes[0] -ne 120){throw 'wrong content'}}
 Check wrong_anchor {Denied {Read-NraVerifiedZip $valid ('0'*64)} '*ZIP SHA256 mismatch*'}
 Check invalid_anchor {Denied {Read-NraVerifiedZip $valid 'x'} '*Expected independent*'}
 Check traversal {$e=$base+@(Entry 'Tests/../evil');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Invalid archive member path*'}
 Check rooted {$e=$base+@(Entry '/evil');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Invalid archive member path*'}
 Check backslash {$e=$base+@(Entry 'Tests\evil');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Invalid archive member path*'}
 Check device {$e=$base+@(Entry 'Tests/CON.txt');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Reserved archive member path*'}
 Check trailing_dot {$e=$base+@(Entry 'Tests/a.');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Reserved archive member path*'}
 Check duplicate {$e=$base+@(Entry 'README.txt');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Duplicate archive member*'}
 Check case_duplicate {$e=$base+@(Entry 'Tests/run-windowsdeploymentlab.ps1');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Duplicate archive member*'}
 Check unknown_top {$e=$base+@(Entry 'Else/x');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Invalid archive member path*'}
 Check symlink {$e=$base+@(Entry 'Tests/link' 'x' (-1610612736));$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Nonregular archive member*'}
 Check reparse {$e=$base+@(Entry 'Tests/link' 'x' 1024);$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Nonregular archive member*'}
 Check directory {$e=$base+@(Entry 'Tests/dir' 'x' 16);$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Nonregular archive member*'}
 Check too_large {$e=$base+@(Entry 'Tests/large' ('a'*2097153));$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*ZIP member size invalid*'}
 Check total_large {$e=$base+@(1..5|ForEach-Object{Entry ('Tests/b'+$_) ('x'*2097152)});$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*ZIP expanded size invalid*'}
 Check too_many {$e=$base+@(1..122|ForEach-Object{Entry ('Tests/m'+$_)});$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*ZIP member count invalid*'}
 Check manifest_hash {$p=Archive $base ((Manifest $base) -replace '^[0-9a-f]{64}',('0'*64));Denied {ReadFixture $p} '*Manifest payload mismatch*'}
 Check manifest_missing {$p=Archive $base (Manifest @($base|Select-Object -Skip 1));Denied {ReadFixture $p} '*Manifest coverage mismatch*'}
 Check manifest_duplicate {$m=Manifest $base;$p=Archive $base ($m+"`n"+($m -split "`n")[0]);Denied {ReadFixture $p} '*Duplicate manifest member*'}
 Check manifest_case {$p=Archive $base ((Manifest $base) -replace 'README.txt','readme.txt');Denied {ReadFixture $p} '*Invalid archive member path*'}
 Check manifest_nonascii {$p=Archive $base ((Manifest $base)+[char]0xE9);Denied {ReadFixture $p} '*Manifest is not ASCII*'}
 Check missing_required {$e=@($base|Where-Object Name -cne 'README.txt');$p=Archive $e (Manifest $e);Denied {ReadFixture $p} '*Required archive member missing*'}
 Check malformed_zip {$p=Join-Path $dir 'bad.zip';[IO.File]::WriteAllText($p,'not a zip');Denied {ReadFixture $p} '*'}
 Check empty_zip {$p=Join-Path $dir 'empty.zip';[IO.File]::WriteAllBytes($p,[byte[]]@());Denied {ReadFixture $p} '*ZIP size invalid*'}
 Check no_mutation_or_auto_elevation {if($ast.Extent.Text -match '(?im)\b(?:Clear-DnsClientCache|ipconfig(?:\.exe)?|netsh(?:\.exe)?|Start-Process|Remove-Item|Checkpoint-Computer)\b'){throw 'unexpected operation'}}
 Check root_isolation {if($ast.Extent.Text -notmatch 'NRA\.Deployment\.Smoke\.' -or $ast.Extent.Text -match 'NetworkRepairAssistant\.Secure\.Lab'){throw 'unexpected deployment root'}}
 $launcherAst=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Start-WindowsDeploymentLab.ps1'),[ref]$null,[ref]$errors)
 if($errors.Count){throw ($errors -join ';')}
 foreach($name in @('New-NraElevationCommand','Get-NraElevationError')){$defs=@($launcherAst.FindAll({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$false));if($defs.Count -ne 1){throw 'Missing unique launcher function'};. ([scriptblock]::Create($defs[0].Extent.Text))}
 Check uac_paths_data_only {$weird="C:\a'`"; & malicious #.zip";$e=New-NraElevationCommand $weird $weird ('a'*64) ('b'*64);$code=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($e));if($code.Contains($weird)){throw 'path leaked into code grammar'};$m=[regex]::Match($code,"FromBase64String\('([A-Za-z0-9+/=]+)'\)");if(-not $m.Success){throw 'missing data encoding'};$data=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($m.Groups[1].Value)));if($data.Zip -cne $weird -or $data.Bootstrap -cne $weird){throw 'path data not preserved'};$pe=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$null,[ref]$pe);if($pe.Count){throw 'generated child syntax invalid'}}
 Check uac_invalid_hash {Denied {New-NraElevationCommand 'a' 'b' 'bad' ('b'*64)} '*Independent SHA256*'}
 Check uac_cancelled {if((Get-NraElevationError ([ComponentModel.Win32Exception]::new(1223))) -cne 'UAC_CANCELLED'){throw 'cancel not recognized'}}
 Check uac_other_error {if((Get-NraElevationError ([ComponentModel.Win32Exception]::new(5))) -cne 'UAC_LAUNCH_FAILED'){throw 'other failure misclassified'}}
 Check uac_wrapped_cancel {if((Get-NraElevationError ([Exception]::new('wrapper',[ComponentModel.Win32Exception]::new(1223)))) -cne 'UAC_CANCELLED'){throw 'wrapped cancel not recognized'}}
 Check uac_oversized_command {Denied {New-NraElevationCommand ('a'*25000) 'b' ('a'*64) ('b'*64)} '*Elevation command too large*'}
 Check uac_child_hash_before_exec {$e=New-NraElevationCommand 'a' 'b' ('a'*64) ('b'*64);$code=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($e));$h=$code.IndexOf('Bootstrap SHA256 mismatch');$x=$code.IndexOf('[scriptblock]::Create');if($h -lt 0 -or $x -lt $h){throw 'hash check missing before execution'}}
 Check uac_child_exec_verified_snapshot {$p=Join-Path $dir 'bootstrap.ps1';[IO.File]::WriteAllText($p,'param($ZipPath,$ExpectedZipSha256,[switch]$SnapshotConfirmed);if($ZipPath -cne "fixture" -or -not $SnapshotConfirmed){throw "bad binding"};[Console]::Out.WriteLine("FIXTURE_CHILD_OK")');$h=(Get-FileHash $p -Algorithm SHA256).Hash;$e=New-NraElevationCommand 'fixture' $p ('a'*64) $h;Assert-FixtureChild (Invoke-FixtureChild $e) 0 'FIXTURE_CHILD_OK'}
 Check uac_child_changed_bootstrap_denied {$p=Join-Path $dir 'bootstrap.ps1';$h=(Get-FileHash $p -Algorithm SHA256).Hash;$e=New-NraElevationCommand 'fixture' $p ('a'*64) $h;[IO.File]::WriteAllText($p,'[Console]::Out.WriteLine("MUTATED_EXECUTED")');Assert-FixtureChild (Invoke-FixtureChild $e) 2 'ELEVATED_LAB_FAILED: Bootstrap SHA256 mismatch'}
 Check child_stderr_preserved {$e=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('[Console]::Out.Write("FIXTURE_CHILD_OK");[Console]::Error.Write("unexpected");exit 0'));$r=Invoke-FixtureChild $e;if($r.RC -ne 0 -or $r.ErrBytes -ne 10 -or [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($r.ErrBase64)) -cne 'unexpected'){throw 'stderr lost'};Denied {Assert-FixtureChild $r 0 'FIXTURE_CHILD_OK'} '*Child stderr bytes=10 base64=*'}
 Check child_wrong_rc_denied {Denied {Assert-FixtureChild ([pscustomobject]@{RC=2;Out='FIXTURE_CHILD_OK';ErrBytes=0;ErrBase64=''}) 0 'FIXTURE_CHILD_OK'} '*Child result mismatch*'}
 Check child_extra_stdout_denied {Denied {Assert-FixtureChild ([pscustomobject]@{RC=0;Out="FIXTURE_CHILD_OK`nMUTATED_EXECUTED";ErrBytes=0;ErrBase64=''}) 0 'FIXTURE_CHILD_OK'} '*Child result mismatch*'}
}finally{[IO.Directory]::Delete($dir,$true)}
Write-Output "TOTAL=$($pass+$fail) PASS=$pass FAIL=$fail";if($fail){exit 1};exit 0
