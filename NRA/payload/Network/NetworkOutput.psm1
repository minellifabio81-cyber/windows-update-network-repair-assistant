Set-StrictMode -Version Latest
function New-NetworkLog {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$Path)
 # This is an ordinary user diagnostic log, NOT a protected transaction journal.
 $enc=New-Object System.Text.UTF8Encoding($true,$true)
 $fs=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try {
  $w=New-Object System.IO.StreamWriter($fs,$enc)
  $w.NewLine="`r`n"; $w.AutoFlush=$true
  return $w
 } catch {$fs.Dispose();throw}
}
function ConvertTo-NetworkLine {
 [CmdletBinding()]param([AllowEmptyString()][string]$Message)
 # Preserve text, punctuation and Unicode; escape control and display-spoofing
 # characters visibly rather than replacing them or allowing line injection.
 $enc=New-Object System.Text.UTF8Encoding($false,$true)
 [void]$enc.GetByteCount($Message)
 [regex]::Replace($Message,'[\x00-\x1F\x7F-\x9F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF\uFFFD]',{param($m) '\u{0:X4}' -f [int][char]$m.Value})
}
function Write-NetworkLine {
 [CmdletBinding()]param([Parameter(Mandatory)][IO.StreamWriter]$Writer,[AllowEmptyString()][string]$Message,[switch]$Quiet)
 $line=ConvertTo-NetworkLine $Message
 $Writer.WriteLine($line)
 if(-not $Quiet){Write-Host $line}
}
Export-ModuleMember -Function New-NetworkLog,ConvertTo-NetworkLine,Write-NetworkLine
