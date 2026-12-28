$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Network/NetworkOutput.psm1') -Force
$p=0;$f=0
function Check($n,$a,$e){if($a -ceq $e){$script:p++;"PASS $n"}else{$script:f++;"FAIL $n expected=$e actual=$a"}}
$items=@('Modalità, velocità, connettività, perché, può, Sì, è già così.','A!B & C (rete) 100% = valore','C:\Users\José\Desktop\rete.log','€ Ω 中文',[char]::ConvertFromUtf32(0x1f642))
$path=Join-Path ([IO.Path]::GetTempPath()) ('Rete_è_!_'+[guid]::NewGuid().ToString('N')+'.log')
$w=$null
try{
 $w=New-NetworkLog $path
 foreach($s in $items){Write-NetworkLine -Writer $w -Message $s -Quiet;Check ('verbatim_'+$p) (ConvertTo-NetworkLine $s) $s}
 $ctl='x'+[char]27+[char]10+[char]0+[char]0xfffd+[char]0xfeff+[char]0x202e+'y'
 $expected='x\u001B\u000A\u0000\uFFFD\uFEFF\u202Ey'
 Write-NetworkLine -Writer $w -Message $ctl -Quiet
 Check control_escape (ConvertTo-NetworkLine $ctl) $expected
 $bad=$false;try{Write-NetworkLine -Writer $w -Message ([string][char]0xd800) -Quiet}catch{$bad=$true};Check invalid_utf16_rejected $bad $true
 $w.Dispose();$w=$null
 $bytes=[IO.File]::ReadAllBytes($path);$enc=New-Object Text.UTF8Encoding($false,$true)
 Check bom ([BitConverter]::ToString($bytes,0,3)) 'EF-BB-BF'
 $text=$enc.GetString($bytes,3,$bytes.Length-3)
 Check exact_log $text ((($items+@($expected)) -join "`r`n")+"`r`n")
 Check no_inner_bom ($text.IndexOf([char]0xfeff)) -1
 Check no_replacement ($text.IndexOf([char]0xfffd)) -1
 Check no_nul ($text.IndexOf([char]0)) -1
 $exists=$false;try{$x=New-NetworkLog $path;$x.Dispose()}catch{$exists=$true};Check refuses_overwrite $exists $true
 Check unchanged ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path))) ([Convert]::ToBase64String($bytes))
 $bad=$false;try{[void]$enc.GetString([byte[]](0xff,0xfe,0x80))}catch{$bad=$true};Check invalid_utf8_rejected $bad $true
 $closed=New-NetworkLog ($path+'.closed');$closed.Dispose();$bad=$false;try{Write-NetworkLine -Writer $closed -Message 'Should fail' -Quiet}catch{$bad=$true};Check write_failure_visible $bad $true
 $visPath=$path+'.visibility';$vw=New-NetworkLog $visPath
 try{
  $silent=@(Write-NetworkLine -Writer $vw -Message 'Solo log: è Ω 中文' -Quiet 6>&1)
  $visible=@(Write-NetworkLine -Writer $vw -Message 'Console: è Ω 中文' 6>&1)
  Check quiet_no_console $silent.Count 0
  Check visible_one_message $visible.Count 1
  Check visible_unicode ([string]$visible[0]) 'Console: è Ω 中文'
 }finally{$vw.Dispose()}
 Check both_saved ([IO.File]::ReadAllText($visPath)) ("Solo log: è Ω 中文`r`nConsole: è Ω 中文`r`n")
}finally{if($null -ne $w){$w.Dispose()};foreach($x in @($path,($path+'.closed'),($path+'.visibility'))){if([IO.File]::Exists($x)){[IO.File]::Delete($x)}}}
"TOTAL=$($p+$f) PASS=$p FAIL=$f";if($f){exit 1};exit 0
