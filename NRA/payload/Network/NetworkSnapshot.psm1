# Read-only diagnostic evidence export; deliberately not a restorable backup.
Set-StrictMode -Version Latest
function New-NetworkSnapshot {
 [CmdletBinding()]param([Parameter(Mandatory)]$Report,[Parameter(Mandatory)][string]$Path)
 if($Report.ProbeVersion -cne '0.1-readonly' -or $Report.InventoryStatus -cnotin @('COLLECTED','INCOMPLETE') -or $Report.RepairAuthorized -isnot [bool] -or $Report.RepairAuthorized -or ($Report.MutationCommands -isnot [int] -and $Report.MutationCommands -isnot [long]) -or $Report.MutationCommands -ne 0){throw 'Inventario non compatibile con esportazione diagnostica'}
 $data=[ordered]@{Schema='network-diagnostic-snapshot/1';Restorable=$false;RepairAuthorized=$false;Inventory=$Report}
 $text=($data | ConvertTo-Json -Depth 16)+"`r`n"
 $text=$text -replace "(?<!`r)`n","`r`n"
 $enc=New-Object Text.UTF8Encoding($true,$true)
 $body=$enc.GetBytes($text);$bytes=[byte[]]($enc.GetPreamble()+$body)
 $hash=[Security.Cryptography.SHA256]::Create()
 try{$digest=([BitConverter]::ToString($hash.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
 $file=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
 $actual=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
 if($actual -cne $digest){throw 'Verifica SHA-256 fotografia fallita'}
 [pscustomobject]@{Path=$Path;Sha256=$actual;InventoryStatus=$Report.InventoryStatus;Restorable=$false;RepairAuthorized=$false}
}
Export-ModuleMember -Function New-NetworkSnapshot
