# WURA network development probe - inventory only, no repair or external probes.
# Windows PowerShell 5.1, ordinary user. Output JSON to stdout.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess) {
    throw 'Windows PowerShell 5.1 x64 required.'
}
function Read-Inventory([string]$Name, [scriptblock]$Query) {
    try {
        $rows = @(& $Query)
        [pscustomobject]@{ Name=$Name; Status='OK'; Count=$rows.Count; Rows=$rows; Error=$null }
    } catch {
        [pscustomobject]@{ Name=$Name; Status='FAILED'; Count=0; Rows=@(); Error=$_.Exception.Message }
    }
}
$begin = [DateTime]::UtcNow
# Explicit default network compartment scope. Hidden adapters are not assumed active.
$sections = @(
    Read-Inventory 'OS' { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop | Select-Object Caption, Version, BuildNumber, OSArchitecture }
    Read-Inventory 'Adapters' { Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object Name, InterfaceDescription, InterfaceIndex, InterfaceGuid, Status, HardwareInterface, Virtual, MediaConnectionState, LinkSpeed }
    Read-Inventory 'IPv4Interfaces' { Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, Dhcp, ConnectionState, InterfaceMetric, AutomaticMetric, NlMtu }
    Read-Inventory 'IPv4Addresses' { Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, IPAddress, PrefixLength, AddressState, PrefixOrigin, SuffixOrigin, SkipAsSource }
    Read-Inventory 'IPv4Routes' { Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric, State, Protocol }
    Read-Inventory 'IPv4DNS' { Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, ServerAddresses }
    Read-Inventory 'IPv6Interfaces' { Get-NetIPInterface -AddressFamily IPv6 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, ConnectionState, InterfaceMetric }
    Read-Inventory 'IPv6DefaultRoutes' { Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore -ErrorAction Stop | Where-Object DestinationPrefix -eq '::/0' | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric, State }
)
$failed = @($sections | Where-Object Status -ne 'OK')
$report = [ordered]@{
    ProbeVersion = '0.1-readonly'
    StartedUTC = $begin.ToString('o')
    FinishedUTC = [DateTime]::UtcNow.ToString('o')
    PowerShell = $PSVersionTable.PSVersion.ToString()
    Scope = 'Default network compartment; hidden adapters included; no external connectivity tests'
    InventoryStatus = $(if ($failed.Count -eq 0) { 'COLLECTED' } else { 'INCOMPLETE' })
    FailedSections = @($failed | ForEach-Object Name)
    Sections = $sections
    RepairAuthorized = $false
    MutationCommands = 0
}
$report | ConvertTo-Json -Depth 8
if ($failed.Count -gt 0) { exit 2 }
exit 0
