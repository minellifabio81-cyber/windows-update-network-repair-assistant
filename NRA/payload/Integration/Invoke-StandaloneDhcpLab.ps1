# Development-only standalone DHCP trial. No automatic dispatch or release.
[CmdletBinding()]param([switch]$ExecuteLab)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path $PSScriptRoot -Parent
$session=$null;$intent=$false;$reported=$false
function Get-Capture {
 [pscustomobject]@{Profile=(Get-BoundedNetworkProfile $root)}
}
function Save-Profile($p,[string]$Name){
 $r=Export-NetworkConfigurationEvidence $p (Join-Path $session.Path ($Name+'.json'))
 [void](Import-NetworkConfigurationEvidence $r.Path $r.Sha256)
 $r.Sha256
}
function Invoke-TargetRenew($Capture,$Assessment){
 # Same single-instance native contract as cumulative dev14-16.
 $instances=@($Capture.Profile.WmiConfigurations)
 if($instances.Count -ne 1){throw 'Native WMI instance not unique'}
 $live=@(CimCmdlets\Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -OperationTimeoutSec 15 -ErrorAction Stop)
 if($live.Count -ne 1 -or $live[0] -isnot [Microsoft.Management.Infrastructure.CimInstance]){throw 'Live WMI instance not unique'}
 $fields=@('Index','InterfaceIndex','SettingID','IPEnabled','DHCPEnabled','IPAddress','IPSubnet','DefaultIPGateway','DNSServerSearchOrder','DHCPServer','DNSDomain','DNSDomainSuffixSearchOrder','IPConnectionMetric')
 $expected=ConvertTo-Json -InputObject ($instances[0]|Select-Object -Property $fields) -Compress -Depth 8
 $observed=ConvertTo-Json -InputObject ($live[0]|Select-Object -Property $fields) -Compress -Depth 8
 if($expected -cne $observed){throw 'Live WMI settings changed before invocation'}
 $fresh=Get-LocalDhcpProfileAssessment $Capture.Profile ([DateTime]::UtcNow)
 if($fresh.Status -cne 'CANDIDATE_REVIEW' -or $fresh.InterfaceGuid -cne $Assessment.InterfaceGuid -or $fresh.InterfaceIndex -ne $Assessment.InterfaceIndex -or $fresh.WmiIndex -ne $Assessment.WmiIndex){throw 'Candidate expired or changed'}
 $instance=$live[0]
 if($instance.CimSystemProperties.ClassName -cne 'Win32_NetworkAdapterConfiguration' -or ($instance.CimSystemProperties.Namespace -ine 'root/cimv2' -and $instance.CimSystemProperties.Namespace -ine 'root\cimv2')){throw 'Unexpected native class'}
 if($instance.IPEnabled -isnot [bool] -or -not $instance.IPEnabled -or $instance.DHCPEnabled -isnot [bool] -or -not $instance.DHCPEnabled -or ([guid]$instance.SettingID).ToString() -cne $Assessment.InterfaceGuid -or $instance.InterfaceIndex -ne $Assessment.InterfaceIndex -or $instance.Index -ne $Assessment.WmiIndex){throw 'Native WMI identity changed'}
 Write-Host '[DHCP] Native RenewDHCPLease invocation starting (result not yet known)'
 $r=CimCmdlets\Invoke-CimMethod -InputObject $instance -MethodName RenewDHCPLease -OperationTimeoutSec 60 -ErrorAction Stop
 if($null -eq $r -or $r -is [array] -or $r.ReturnValue -isnot [uint32]){throw 'Unexpected native method result'}
 return $r.ReturnValue
}
try{
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 if($ExecuteLab){throw 'DEV20_EXECUTION_DISABLED: trusted Windows deployment and native validation pending'}
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required for plan mode'}
 Import-Module (Join-Path $PSScriptRoot 'PackageIntegrity.psm1') -Force
 $integrity=Confirm-PackageIntegrity $root;Write-Host ('PACKAGE_INTEGRITY_OK Files='+$integrity.VerifiedFiles)
 foreach($m in @('StandaloneSession','PendingRenameStatus')){Import-Module (Join-Path $PSScriptRoot ($m+'.psm1')) -Force}
 foreach($m in @('NetworkTopology.ReadOnly','NetworkConfigurationEvidence')){Import-Module (Join-Path $root ('Network/'+$m+'.psm1')) -Force}
 . (Join-Path $PSScriptRoot 'NetworkConfigurationCapture.ps1')
 . (Join-Path $PSScriptRoot 'StandaloneLabCommon.ps1')
 Import-Module (Join-Path $PSScriptRoot 'BoundedReadProvider.psm1') -Force
 . (Join-Path $PSScriptRoot 'BoundedProfile.ps1')
 $initial=Get-Capture;$assessment=Get-LocalDhcpProfileAssessment $initial.Profile ([DateTime]::UtcNow)
 Write-Host ('DHCP: '+$assessment.Status+' | '+$assessment.Reason)
 if(-not $ExecuteLab){Write-Host 'STANDALONE_DHCP_PLAN_ONLY; no network mutation or authorization.';exit 0}
 Assert-StandaloneWindows
 $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
 if($cs.Manufacturer -notmatch 'VMware' -or -not $cs.HypervisorPresent){throw 'VMware lab only; not VM attestation'}
 if($assessment.Status -cne 'CANDIDATE_REVIEW'){Write-Host 'BLOCKED_NO_INTENT';exit 4}
 Assert-PendingClear
 if((Read-Host 'Confirm isolated VM, usable snapshot, targeted DHCP renewal (SI/NO)') -cne 'SI'){Write-Host 'CANCELLED';exit 1}
 $session=New-StandaloneLabSession -Mode DHCP;Write-Host ('Protected session: '+$session.Path)
 Add-StandaloneLabEvent $session PREPARED 'DHCP laboratory only; no automatic recovery'
 if((Read-Host 'Create and verify Windows restore point (SI/NO)') -cne 'SI'){Add-StandaloneLabEvent $session CANCELLED;exit 1}
 $description='NRA_DHCP_LAB_'+[guid]::NewGuid().ToString('N')
 Checkpoint-Computer -Description $description -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
 $rp=Get-VerifiedRestorePoint $description
 Add-StandaloneLabEvent $session AUTHORIZED ('RestoreId='+$rp.SequenceNumber+'; Description='+$description)
 # The manual pause is before the new profile and final APIPA gate, as in dev14.
 if((Read-Host 'Enable DHCP server on isolated test network only. Server available (SI/NO)') -cne 'SI'){Add-StandaloneLabEvent $session CANCELLED;exit 1}
 Assert-PendingClear;[void](Get-VerifiedRestorePoint $description)
 $before=Get-Capture;$a=Get-LocalDhcpProfileAssessment $before.Profile ([DateTime]::UtcNow)
 if($a.Status -cne 'CANDIDATE_REVIEW' -or $a.InterfaceGuid -cne $assessment.InterfaceGuid -or $a.InterfaceIndex -ne $assessment.InterfaceIndex -or $a.WmiIndex -ne $assessment.WmiIndex -or $before.Profile.MachineBinding -cne $initial.Profile.MachineBinding -or $before.Profile.BootUTC -cne $initial.Profile.BootUTC){Add-StandaloneLabEvent $session BLOCKED 'APIPA candidate gone or changed';Write-Host 'BLOCKED_NO_INTENT; retain session and restore snapshot';exit 4}
 $beforeHash=Save-Profile $before.Profile Before
 $current=Get-Capture
 if(-not (Test-NetworkDhcpCandidateUnchanged $before.Profile $current.Profile ([DateTime]::UtcNow))){throw 'Candidate changed before intent'}
 Assert-PendingClear;[void](Get-VerifiedRestorePoint $description)
 Add-StandaloneLabEvent $session INTENT ('BeforeSHA256='+$beforeHash+'; TargetGuid='+$a.InterfaceGuid+'; WmiIndex='+$a.WmiIndex+'; ScriptSHA256='+(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash)
 $intent=$true
 $last=Get-Capture
 if(-not (Test-NetworkDhcpCandidateUnchanged $before.Profile $last.Profile ([DateTime]::UtcNow))){throw 'Candidate changed after intent; no invocation authorized'}
 $rc=Invoke-TargetRenew $last $a
 $result=Get-NetworkDhcpMethodResult $rc;Write-Host ('DHCP native return value: '+$rc)
 if($result.Status -ceq 'PENDING_REBOOT'){Add-StandaloneLabEvent $session COMMAND_REBOOT ('ReturnValue='+$rc);Add-StandaloneLabEvent $session PENDING_REBOOT;Write-Host 'STANDALONE_DHCP_PENDING_REBOOT; retain session';exit 20}
 if($result.Status -cne 'COMMAND_REPORTED_REVIEW'){Add-StandaloneLabEvent $session COMMAND_FAILED ('ReturnValue='+$rc);Add-StandaloneLabEvent $session STOP_PARTIAL;Write-Host 'STANDALONE_DHCP_ERROR_REVIEW; retain session';exit 2}
 $reported=$true;Add-StandaloneLabEvent $session COMMAND_OK ('ReturnValue='+$rc)
 $after=Get-Capture;$afterHash=Save-Profile $after.Profile After
 $comparison=Compare-NetworkConfigurationEvidence $before.Profile $after.Profile
 if($comparison.Status -ceq 'BLOCKED' -or $comparison.RebootObserved){throw 'Post profile not comparable'}
 Add-StandaloneLabEvent $session POST_PROFILE_CAPTURED ('AfterSHA256='+$afterHash+'; Comparison='+$comparison.Status)
 Write-Host ('STANDALONE_DHCP_POST_PROFILE_REVIEW | '+$comparison.Status+'; RepairCertified=False; UnlockAuthorized=False. Preserve evidence and restore snapshot.');exit 21
}catch{
 Write-Host ('BLOCKED_OR_REVIEW: '+$_.Exception.Message)
 if($null -ne $session){try{if($intent){if($reported){Add-StandaloneLabEvent $session POST_UNCONFIRMED $_.Exception.Message}else{Add-StandaloneLabEvent $session COMMAND_FAILED $_.Exception.Message};Add-StandaloneLabEvent $session STOP_PARTIAL}else{Add-StandaloneLabEvent $session BLOCKED $_.Exception.Message}}catch{Write-Host 'Journal incomplete; do not unlock.'};Write-Host 'Retain Active.session. Preserve evidence and restore snapshot.'}
 exit 2
}
