# Pure decision layer, no Windows API or mutating commands. PowerShell 5.1 syntax.
Set-StrictMode -Version Latest
function Get-NetworkDecision {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('OK','FAILED','AMBIGUOUS')][string]$Inventory,
        [Parameter(Mandatory)][ValidateSet('NONE','SINGLE','MULTIPLE')][string]$Adapters,
        [Parameter(Mandatory)][ValidateSet('DHCP','STATIC','UNKNOWN')][string]$Mode,
        [Parameter(Mandatory)][ValidateSet('VALID','APIPA','MISSING','DUPLICATE','UNKNOWN')][string]$IPv4,
        [Parameter(Mandatory)][ValidateSet('PRESENT','ABSENT','UNKNOWN')][string]$Gateway,
        [Parameter(Mandatory)][ValidateSet('PASS','FAIL','UNKNOWN')][string]$Dns,
        [Parameter(Mandatory)][ValidateSet('PASS','FAIL','UNKNOWN','MIXED','NOT_CONFIRMED')][string]$Tcp,
        [Parameter(Mandatory)][object]$BoundEvidence,
        [Parameter(Mandatory)][object]$ComplexTopology
    )
    if($BoundEvidence -isnot [bool] -or $ComplexTopology -isnot [bool]){throw 'Boolean evidence required'}
    if($Tcp -in @('MIXED','NOT_CONFIRMED')){$Tcp='UNKNOWN'}
    $issue='UNKNOWN'; $action='NONE'; $why='Evidenza insufficiente'
    if ($Inventory -ne 'OK') { $why='Inventario non affidabile' }
    elseif ($Adapters -eq 'NONE') { $issue='NO_ADAPTER'; $why='Nessuna interfaccia disponibile' }
    elseif ($IPv4 -eq 'DUPLICATE') { $issue='DUPLICATE_IP'; $why='Conflitto IP: richiede verifica manuale' }
    elseif ($Adapters -ne 'SINGLE' -or $ComplexTopology -or -not $BoundEvidence) { $issue='AMBIGUOUS'; $why='Percorso o topologia non univoci' }
    elseif ($Mode -eq 'UNKNOWN' -or $IPv4 -eq 'UNKNOWN' -or $Gateway -eq 'UNKNOWN') { $why='Configurazione incompleta o non verificabile' }
    elseif ($Mode -eq 'STATIC' -and ($IPv4 -ne 'VALID' -or $Gateway -eq 'ABSENT')) { $issue='STATIC_CONFIG'; $why='Configurazione statica da preservare' }
    elseif ($Mode -eq 'DHCP' -and $IPv4 -in @('APIPA','MISSING')) { $issue='DHCP'; $action='RENEW'; $why='Tentativo DHCP mirato senza release preventiva' }
    elseif ($IPv4 -ne 'VALID') { $why='IPv4 non utilizzabile' }
    elseif ($Gateway -eq 'ABSENT') { $issue='GATEWAY'; $why='Gateway assente, diagnosi manuale' }
    elseif ($Dns -eq 'PASS' -and $Tcp -eq 'PASS') { $issue='HEALTHY'; $why='Controlli riusciti' }
    elseif ($Dns -eq 'FAIL' -and $Tcp -eq 'PASS') { $issue='DNS'; $action='FLUSH_DNS'; $why='Intervento minimo, cache DNS globale' }
    elseif ($Tcp -eq 'FAIL') { $issue='INTERNET'; $why='Accesso non confermato: non prova un guasto locale' }
    [pscustomobject]@{ Issue=$issue; ProposedAction=$action; Reason=$why; RequiresConsent=($action -ne 'NONE') }
}
function Test-NetworkActionGate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('NONE','RENEW','FLUSH_DNS','RELEASE','WINSOCK','TCPIP')][string]$Action,
        [Parameter(Mandatory)][ValidateSet('NONE','RENEW','FLUSH_DNS','RELEASE','WINSOCK','TCPIP')][string]$CurrentProposal,
        [Parameter(Mandatory)][object]$Consent,
        [Parameter(Mandatory)][object]$ProtectedSession,
        [Parameter(Mandatory)][object]$RestorePointVerified,
        [Parameter(Mandatory)][object]$InventoryFresh,
        [Parameter(Mandatory)][object]$IdentityUnchanged,
        [Parameter(Mandatory)][object]$DhcpConfirmed,
        [Parameter(Mandatory)][object]$JournalReady,
        [Parameter(Mandatory)][object]$DryRun
    )
    foreach($flag in @($Consent,$ProtectedSession,$RestorePointVerified,$InventoryFresh,$IdentityUnchanged,$DhcpConfirmed,$JournalReady,$DryRun)){
        if($flag -isnot [bool]){return [pscustomobject]@{Allowed=$false;Action=$Action}}
    }
    # Deliberately fail closed: advanced actions have no production implementation yet.
    $allowed = $Action -in @('RENEW','FLUSH_DNS') -and $Action -eq $CurrentProposal -and $Consent -and $ProtectedSession -and $RestorePointVerified -and $InventoryFresh -and $IdentityUnchanged -and $JournalReady -and -not $DryRun
    if ($Action -eq 'RENEW' -and -not $DhcpConfirmed) { $allowed=$false }
    [pscustomobject]@{ Allowed=[bool]$allowed; Action=$Action }
}
Export-ModuleMember -Function Get-NetworkDecision,Test-NetworkActionGate
