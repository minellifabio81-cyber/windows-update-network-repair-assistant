Set-StrictMode -Version Latest
function Confirm-PackageIntegrity {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$Root)
 $rootPath=[IO.Path]::GetFullPath($Root)
 $dir=[IO.DirectoryInfo]::new($rootPath)
 # Reject reparse points, including ancestors of the package.
 while($null -ne $dir){$a=[IO.File]::GetAttributes($dir.FullName);if(($a -band [IO.FileAttributes]::ReparsePoint) -or -not ($a -band [IO.FileAttributes]::Directory)){throw 'Unsafe package ancestor'};$dir=$dir.Parent}
 $manifest=Join-Path $rootPath 'SHA256SUMS.txt'
 $a=[IO.File]::GetAttributes($manifest)
 if(($a -band [IO.FileAttributes]::ReparsePoint) -or ($a -band [IO.FileAttributes]::Directory)){throw 'Unsafe manifest'}
 $stream=[IO.FileStream]::new($manifest,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  if($stream.Length -le 0 -or $stream.Length -gt 1048576){throw 'Manifest size invalid'}
  $bytes=[byte[]]::new([int]$stream.Length);$offset=0
  while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'Manifest truncated'};$offset+=$n}
  if($stream.ReadByte() -ne -1){throw 'Manifest changed during read'}
 }finally{$stream.Dispose()}
 foreach($byte in $bytes){if($byte -ne 13 -and $byte -ne 10 -and ($byte -lt 32 -or $byte -gt 126)){throw 'Manifest must be ASCII'}}
 $expected=@{}
 $reader=[IO.StringReader]::new([Text.Encoding]::ASCII.GetString($bytes))
 try{while($null -ne ($line=$reader.ReadLine())){
  if($line -cnotmatch '\A([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)\z'){throw 'Invalid manifest line'}
  $hash=$Matches[1];$rel=$Matches[2]
  foreach($segment in $rel.Split('/')){if($segment -in @('.','..') -or $segment.EndsWith('.') -or $segment -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)'){throw 'Invalid manifest path'}}
  if($rel -ieq 'SHA256SUMS.txt' -or $expected.ContainsKey($rel)){throw 'Duplicate or reserved manifest path'}
  $expected[$rel]=[pscustomobject]@{Path=$rel;Hash=$hash}
 }}finally{$reader.Dispose()}
 if($expected.Count -eq 0){throw 'Empty manifest'}
 $dirs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
 foreach($rel in $expected.Keys){$parts=$rel.Split('/');for($i=1;$i -lt $parts.Length;$i++){[void]$dirs.Add(($parts[0..($i-1)] -join '/'))}}
 $seen=@{};$pending=New-Object 'System.Collections.Generic.Queue[string]';$pending.Enqueue($rootPath)
 while($pending.Count){
  $current=$pending.Dequeue()
  foreach($path in [IO.Directory]::EnumerateFileSystemEntries($current)){
   $attrs=[IO.File]::GetAttributes($path)
   if($attrs -band [IO.FileAttributes]::ReparsePoint){throw 'Unsafe package member'}
   $relative=$path.Substring($rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar).Length+1).Replace('\','/')
   if($attrs -band [IO.FileAttributes]::Directory){if(-not $dirs.Contains($relative)){throw ('Unexpected package directory: '+$relative)};$pending.Enqueue($path);continue}
   if($relative -ceq 'SHA256SUMS.txt'){continue}
   if($seen.ContainsKey($relative) -or -not $expected.ContainsKey($relative) -or $expected[$relative].Path -cne $relative){throw ('Unexpected or ambiguous package member: '+$relative)}
   $h=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
   if($h -cne $expected[$relative].Hash){throw ('SHA-256 mismatch: '+$relative)}
   $seen[$relative]=$true
  }
 }
 if($seen.Count -ne $expected.Count){throw 'Package members missing'}
 [pscustomobject]@{Status='PACKAGE_INTEGRITY_OK';VerifiedFiles=$seen.Count}
}
Export-ModuleMember -Function Confirm-PackageIntegrity
