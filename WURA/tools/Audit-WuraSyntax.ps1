param([string]$Root=(Join-Path (Split-Path $PSScriptRoot -Parent) "payload"))
$ErrorActionPreference='Stop'
$files=@(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter '*.ps1')
foreach($f in $files){$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$t,[ref]$e);if($e.Count){throw ('Syntax '+$f.FullName+': '+($e|Out-String))}}
Write-Output "PASS PS source syntax: $($files.Count) files"
$s=[IO.File]::ReadAllText((Join-Path $Root 'WURA_Standalone_RC15.bat'),[Text.Encoding]::ASCII)
foreach($n in 'ScmSource','NativeSource'){
    $m=[regex]::Match($s,('(?ms)\$script:'+$n+"=@'\r\n(.*?)\r\n'@"))
    if(!$m.Success){throw "C# source missing: $n"}
    Add-Type -TypeDefinition $m.Groups[1].Value -Language CSharp -ErrorAction Stop
    Write-Output "PASS $n C# compile (no native API call)"
}
