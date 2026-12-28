param([string]$Bat=(Join-Path $PSScriptRoot 'WURA_Standalone_RC15.bat'),[switch]$RealReadOnly)
$ErrorActionPreference='Stop'
$source=[IO.File]::ReadAllText($Bat,[Text.Encoding]::ASCII)
foreach($name in @('Get-TrustedCacheWindowsRoot','Assert-CacheRootAcl')){
    $m=[regex]::Match($source,('(?ms)^function '+$name+'(?:\(| \{).*?^\}'))
    if(!$m.Success){throw "Missing $name"};. ([scriptblock]::Create($m.Value))
}
if($RealReadOnly){
    if($env:OS -cne 'Windows_NT'){throw 'Real ACL preflight requires Windows'}
    $win=Get-TrustedCacheWindowsRoot
    if(-not $win){throw 'Windows root unavailable'}
    $paths=@( (Join-Path $win 'SoftwareDistribution'), (Join-Path $win 'System32\catroot2') )
    $clear=$true
    foreach($path in $paths){
        try{
            $attr=[IO.File]::GetAttributes($path)
            if(($attr -band [IO.FileAttributes]::ReparsePoint) -or -not ($attr -band [IO.FileAttributes]::Directory)){throw 'Invalid cache directory'}
            Assert-CacheRootAcl $path
            Write-Output ('CACHE_ACL_READONLY PASS '+$path)
        }catch{$clear=$false;Write-Output ('CACHE_ACL_READONLY BLOCK '+$path+' | '+$_.Exception.Message)}
    }
    if($clear){Write-Output 'CACHE_ACL_READONLY_RESULT=PASS'}else{Write-Output 'CACHE_ACL_READONLY_RESULT=BLOCKED_OR_UNAVAILABLE'}
    return
}
function Get-TrustedCacheWindowsRoot { 'C:\Windows' }
$guard=(Get-Command Assert-CacheRootAcl).ScriptBlock
$admin='S-1-5-32-544';$system='S-1-5-18';$ti='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';$crypt='S-1-5-80-242729624-280608522-2219052887-3187409060-2225943459';$users='S-1-5-32-545';$creator='S-1-3-0'
function Rule($sid,$rights,$prop=0){[pscustomobject]@{IdentityReference=[pscustomobject]@{Value=$sid};FileSystemRights=[Security.AccessControl.FileSystemRights]$rights;AccessControlType='Allow';PropagationFlags=[Security.AccessControl.PropagationFlags]$prop}}
function Get-Acl {param($LiteralPath,$ErrorAction) $o=[pscustomobject]@{OwnerSid=$script:owner;Rules=$script:rules};$o|Add-Member ScriptMethod GetOwner {param($type) [pscustomobject]@{Value=$this.OwnerSid}};$o|Add-Member ScriptMethod GetAccessRules {param($a,$b,$c) $this.Rules};$o}
$standard=@((Rule $ti 2032127),(Rule $system 2032127),(Rule $admin 2032127),(Rule $users 131241),(Rule $creator 2032127 2),(Rule 'S-1-15-2-1' 131241),(Rule 'S-1-15-2-2' 131241))
$script:owner=$admin;$script:rules=$standard
function Check-Case($name,$fn,$path,$expect){$actual='ALLOW';try{&$fn $path}catch{$actual='BLOCK';$reason=$_.Exception.Message};if($actual -ne $expect){throw "$name expected=$expect actual=$actual $reason"};Write-Host "PASS $name expected=$expect actual=$actual"}
$script:rules=$standard+@(Rule $crypt 2032127)
Check-Case CR $guard 'C:\Windows\System32\catroot2' ALLOW
Check-Case CR_backup $guard 'C:\Windows\System32\catroot2.WURA_20261208_180843_1' ALLOW
Check-Case CR_preserved $guard 'C:\Windows\System32\catroot2.WURA_SAVED_20261208_180843_1' ALLOW
Check-Case SD_crypt $guard 'C:\Windows\SoftwareDistribution' BLOCK
Check-Case Other_path $guard 'C:\Temp\catroot2' BLOCK
Check-Case Sibling $guard 'C:\Windows\System32\catroot2.evil' BLOCK
Check-Case Child $guard 'C:\Windows\System32\catroot2\sub' BLOCK
Check-Case Invalid_stamp $guard 'C:\Windows\System32\catroot2.WURA_20261208_180843_123456' BLOCK
$script:rules=$standard+@(Rule $crypt 2032127;Rule $users 2)
Check-Case untrusted_user $guard 'C:\Windows\System32\catroot2' BLOCK
$script:rules=$standard+@(Rule $crypt 2032127);$script:owner=$crypt
Check-Case crypt_owner $guard 'C:\Windows\System32\catroot2' BLOCK
$script:owner=$admin;$script:rules=$standard
Check-Case SD $guard 'C:\Windows\SoftwareDistribution' ALLOW
$script:rules=$standard+@(Rule $crypt 2032127)
Check-Case CR_case_insensitive $guard 'c:\windows\SYSTEM32\CATROOT2' ALLOW
Check-Case CR_wrong_drive $guard 'D:\Windows\System32\catroot2' BLOCK
Check-Case CR_parent $guard 'C:\Windows\System32' BLOCK
Write-Host 'TOTAL=14 PASS=14 FAIL=0'
