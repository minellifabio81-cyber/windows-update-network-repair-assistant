param([string]$Bat = (Join-Path $PSScriptRoot '../../WURA/payload/WURA_Standalone_RC15.bat'))

$ErrorActionPreference = 'Stop'
$script:sourceText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Bat).Path, [Text.Encoding]::ASCII)
$marker = ":WURA_PS_PAYLOAD`r`n"
$start = $script:sourceText.IndexOf($marker, [StringComparison]::Ordinal)
if ($start -lt 0) { throw 'WURA fixture payload is missing' }

# Import only the existing synthetic flow harness. Do not execute the BAT or its fixture entry point.
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput(
    $script:sourceText.Substring($start + $marker.Length), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ('Invalid fixture payload: ' + ($errors -join '; ')) }
foreach ($name in 'Log','Result','Native','NewDir','Section','Normalize','FlowCase','TestFlowCases') {
    $definition = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if ($definition.Count -ne 1) { throw "Expected one fixture function named $name" }
    . ([scriptblock]::Create($definition[0].Extent.Text))
}

$script:total = 0
$script:failed = 0
$script:report = $null
$script:cmd = Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'
$script:work = Join-Path ([IO.Path]::GetTempPath()) ('WURA-Flow-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $script:work)
try {
    TestFlowCases
    if ($script:total -ne 20 -or $script:failed -ne 0) {
        throw "DISM/SFC flow simulation failed: ${script:failed}/${script:total}"
    }
    Write-Output 'RESTOREHEALTH_FLOW_SIMULATION PASS=20 EXPECTED=20 NATIVE_REPAIR=NOT_RUN'
} finally {
    Remove-Item -LiteralPath $script:work -Recurse -Force
}
