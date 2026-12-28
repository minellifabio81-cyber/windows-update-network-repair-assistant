function Get-TrustedCacheWindowsRoot {
    # Match the native cache adapter's Windows root check. Linux fixtures mock this function.
    $win=[Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
    if(-not $win -or -not $env:SystemRoot){return ''}
    $win=[IO.Path]::GetFullPath($win)
    if(-not [string]::Equals($win,[IO.Path]::GetFullPath($env:SystemRoot),[StringComparison]::OrdinalIgnoreCase)){throw 'Windows root mismatch'}
    return $win
}

function Assert-CacheRootAcl([string]$Path) {
    # Refuse unexpected root ownership or any effective untrusted write/delete/ACL right.
    # This proves root identity/provenance, not the integrity of every cached payload.
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted=@('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Cache root owner untrusted'}
    # write data/add file, append/create directory, write EA, delete child, write attributes, delete, WRITE_DAC, WRITE_OWNER
    $unsafe=0x500D0156
    # CryptSvc is trusted for ACEs on the fixed catroot2 directory and its WURA backups only.
    # Never extend the owner allowlist; never grant permissions or alter ACLs.
    $aceTrusted=@($trusted)
    $winRoot=Get-TrustedCacheWindowsRoot
    if($winRoot){
        $crPattern='\A'+[regex]::Escape($winRoot.TrimEnd([char]92)+'\System32\catroot2')+'(?:\.WURA_(?:SAVED_)?[0-9]{8}_[0-9]{6}_[0-9]{1,5})?\z'
        if($Path -match $crPattern){$aceTrusted+='S-1-5-80-242729624-280608522-2219052887-3187409060-2225943459'}
    }
    foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $aceTrusted -and -not ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ([int64]$r.FileSystemRights -band $unsafe)){throw ('Cache root has untrusted mutation rights: Path='+$Path+' SID='+$r.IdentityReference.Value+' Rights='+$r.FileSystemRights)}
    }
}
