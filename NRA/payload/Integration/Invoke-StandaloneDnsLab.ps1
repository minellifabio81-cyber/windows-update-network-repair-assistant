# Development-only standalone DNS trial. Never auto-elevates, never dispatches from diagnosis.
[CmdletBinding()]param([switch]$ExecuteLab)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path $PSScriptRoot -Parent
$session=$null;$intent=$false;$reported=$false
function Get-Profile {
 $p=Get-BoundedNetworkProfile $root
 if($p.DnsPolicyObserved -ne $false -or @($p.PersistentRoutes).Count -ne 0 -or @($p.WmiConfigurations).Count -ne 1 -or $p.WmiConfigurations[0].DHCPEnabled -ne $true){throw 'DNS policy, persistent routes or WMI topology not eligible'}
 $t=Get-NetworkTopology $p.Inventory
 if($t.Status -cne 'CANDIDATE' -or $t.Mode -cne 'DHCP' -or @($t.Dns).Count -ne 1){throw 'No simple DHCP DNS path'}
 foreach($name in @('IPAddress','SubnetMask','DefaultGateway','NameServer','SearchList')){
  $f=@($p.RegistryFields|Where-Object Name -ceq $name);if($f.Count -ne 1){throw 'Registry field missing'}
  if($f[0].Present -and ($f[0].Kind -cne 'String' -or $f[0].Value -cne '')){throw ('Static or custom setting: '+$name)}
 }
 $p
}
function Observe($p){
 Invoke-BoundedReadProvider -Timeout 120 -Arguments @($root,(Get-NetworkTopology $p.Inventory)) -Block {
  param($PackageRoot,$t)
  foreach($m in @('NetworkTopology.ReadOnly','StandaloneDnsAssessment')){Import-Module (Join-Path $PackageRoot ('Network/'+$m+'.psm1')) -Force -ErrorAction Stop}
  $system=[Environment]::GetFolderPath('System');Import-Module (Join-Path $system 'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1') -Force
 $started=[DateTime]::UtcNow;$tcp=@();$dns=@()
 foreach($ip in @('1.1.1.1','8.8.8.8')){
  $v=Test-NetConnection -ComputerName $ip -Port 443 -WarningAction SilentlyContinue -ErrorAction Stop
  $src=$v.SourceAddress;if($null -ne $src -and $null -ne $src.PSObject.Properties['IPAddress']){$src=$src.IPAddress}
  $tcp+=@([pscustomobject]@{RemoteAddress=[string]$v.RemoteAddress;Port=[int]$v.RemotePort;InterfaceAlias=[string]$v.InterfaceAlias;SourceAddress=[string]$src;TcpTestSucceeded=$v.TcpTestSucceeded})
 }
 foreach($name in @('www.microsoft.com.','www.cloudflare.com.')){foreach($mode in @('SYSTEM','EXPLICIT')){
  $queryArgs=@{Name=$name;Type='A';DnsOnly=$true;NoHostsFile=$true;ErrorAction='Stop'};$server=''
  if($mode -ceq 'EXPLICIT'){$server=[string]$t.Dns[0];$queryArgs.Server=$server}
  $status='UNKNOWN';$errorId='';$answers=@()
  try{$rows=@(DnsClient\Resolve-DnsName @queryArgs);foreach($row in $rows){if($row.Type -eq 'A'){$ip=$null;if([Net.IPAddress]::TryParse([string]$row.IPAddress,[ref]$ip) -and $ip.AddressFamily -eq 'InterNetwork' -and -not [Net.IPAddress]::IsLoopback($ip) -and -not $ip.Equals([Net.IPAddress]::Any)){$answers+=@($ip.ToString())}}};if($answers.Count){$status='ANSWER'}}catch{$errorId=$_.FullyQualifiedErrorId;if($errorId -cmatch '^(DNS_ERROR_RCODE_NAME_ERROR|DNS_INFO_NO_RECORDS)(,|$)'){$status='NEGATIVE'}}
  $dns+=@([pscustomobject]@{Name=$name;Mode=$mode;Server=$server;Status=$status;Answers=$answers;ErrorId=$errorId})
 }}
 [pscustomobject]@{StartedUTC=$started.ToString('o');FinishedUTC=[DateTime]::UtcNow.ToString('o');Tcp=$tcp;Dns=$dns;Assessment=(Get-StandaloneDnsAssessment $t $tcp $dns)}
 }
}
function Assert-Unchanged($a,$b){$c=Compare-NetworkConfigurationEvidence $a $b;if($c.Status -cne 'RECORDED_SETTINGS_UNCHANGED' -or $c.RebootObserved){throw ('Configuration changed or unverified: '+$c.Status)}}

try{
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess){throw 'Windows PowerShell 5.1 x64 required'}
 if($ExecuteLab){throw 'DEV20_EXECUTION_DISABLED: trusted Windows deployment and native validation pending'}
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required for plan mode'}
 Import-Module (Join-Path $PSScriptRoot 'PackageIntegrity.psm1') -Force
 $integrity=Confirm-PackageIntegrity $root;Write-Host ('PACKAGE_INTEGRITY_OK Files='+$integrity.VerifiedFiles)
 foreach($m in @('StandaloneSession','PendingRenameStatus')){Import-Module (Join-Path $PSScriptRoot ($m+'.psm1')) -Force}
 foreach($m in @('NetworkTopology.ReadOnly','NetworkConfigurationEvidence','StandaloneDnsAssessment')){Import-Module (Join-Path $root ('Network/'+$m+'.psm1')) -Force}
 . (Join-Path $PSScriptRoot 'NetworkConfigurationCapture.ps1')
 . (Join-Path $PSScriptRoot 'StandaloneLabCommon.ps1')
 Import-Module (Join-Path $PSScriptRoot 'BoundedReadProvider.psm1') -Force
 . (Join-Path $PSScriptRoot 'BoundedProfile.ps1')
 $before=Get-Profile;$ob=Observe $before;$fresh=Get-Profile;Assert-Unchanged $before $fresh
 Write-Host ('DNS: '+$ob.Assessment.Status+' | '+$ob.Assessment.Reason)
 if(-not $ExecuteLab){Write-Host 'STANDALONE_DNS_PLAN_ONLY; no network mutation or authorization.';exit 0}
 Assert-StandaloneWindows
 $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
 if($cs.Manufacturer -notmatch 'VMware' -or -not $cs.HypervisorPresent){throw 'VMware lab only; not VM attestation'}
 if($ob.Assessment.Status -cnotin @('HEALTHY_OBSERVED','CANDIDATE_REVIEW')){throw 'DNS evidence insufficient for lab trial'}
 Assert-PendingClear
 if((Read-Host 'Confirm isolated VM, usable snapshot, global DNS cache flush (SI/NO)') -cne 'SI'){Write-Host 'CANCELLED';exit 1}
 $session=New-StandaloneLabSession -Mode DNS
 Write-Host ('Protected session: '+$session.Path)
 Add-StandaloneLabEvent $session PREPARED 'DNS laboratory only; no automatic recovery'
 if((Read-Host 'Create and verify Windows restore point (SI/NO)') -cne 'SI'){Add-StandaloneLabEvent $session CANCELLED;exit 1}
 $description='NRA_DNS_LAB_'+[guid]::NewGuid().ToString('N')
 Checkpoint-Computer -Description $description -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
 $rp=Get-VerifiedRestorePoint $description
 Add-StandaloneLabEvent $session AUTHORIZED ('RestoreId='+$rp.SequenceNumber+'; Description='+$description)
 # Reacquire after user interaction; changed or unknown state blocks.
 $b=Get-Profile;Assert-Unchanged $fresh $b;$obs=Observe $b;$current=Get-Profile;Assert-Unchanged $b $current
 if($obs.Assessment.Status -cne $ob.Assessment.Status){throw 'DNS observation changed'}
 $export=Export-NetworkConfigurationEvidence $current (Join-Path $session.Path 'Before.json')
 $beforeDnsHash=Save-StandaloneLabObservation $session BeforeDns $obs
 [void](Get-VerifiedRestorePoint $description);Assert-PendingClear
 Add-StandaloneLabEvent $session INTENT ('BeforeSHA256='+$export.Sha256+'; BeforeDnsSHA256='+$beforeDnsHash+'; DNS='+$obs.Assessment.Status+'; ScriptSHA256='+(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash)
 $intent=$true
 # Dormant candidate: fixed child, bounded pipes, no retry/fallback. The ExecuteLab
 # gate above remains closed until the complete operational handoff is verified.
 $nativeModule=Import-Module (Join-Path $PSScriptRoot 'BoundedNativeCapture.psm1') -Force -PassThru -ErrorAction Stop
 $worker=@'
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
try {
 $system=[Environment]::GetFolderPath('System')
 Import-Module (Join-Path $system 'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1') -Force -ErrorAction Stop
 DnsClient\Clear-DnsClientCache -ErrorAction Stop -Confirm:$false -WhatIf:$false | Out-Null
 $bytes=[Text.Encoding]::ASCII.GetBytes('NRA_DNS_COMMAND_REPORTED');[Console]::OpenStandardOutput().Write($bytes,0,$bytes.Length)
 exit 0
}catch{[Console]::Error.WriteLine('DNS_COMMAND_ERROR');exit 2}
'@
 $system=[Environment]::GetFolderPath('System')
 $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe';$si.WorkingDirectory=$system
 $si.Arguments='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($worker))
 $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true;$si.RedirectStandardInput=$true
 $o=[IO.MemoryStream]::new();$e=[IO.MemoryStream]::new();$capture=$null;$failure=''
 try{
  try{$capture=& $nativeModule {param($si,$o,$e) Invoke-BoundedNativeProcess -StartInfo $si -Stdout $o -Stderr $e -TimeoutSeconds 45 -MaxBytes 65536} $si $o $e}catch{$failure=$_.Exception.Message}
  $transport=& $nativeModule {param($r,$o,$e,$f) Get-NativeMutationTransportReview $r $o.ToArray() $e.ToArray() $f} $capture $o $e $failure
  if($transport.Status -cne 'COMMAND_REPORTED_REVIEW'){throw ('DNS native outcome uncertain: '+$transport.Reason+'; RC='+$transport.ExitCode+'; stdout='+$transport.StdoutBytes+'; stderr='+$transport.StderrBytes)}
 }finally{$o.Dispose();$e.Dispose()}
 $reported=$true;Add-StandaloneLabEvent $session COMMAND_OK
 $after=Get-Profile;$post=Observe $after;$end=Get-Profile;Assert-Unchanged $after $end;Assert-Unchanged $current $end
 $e=Export-NetworkConfigurationEvidence $end (Join-Path $session.Path 'After.json')
 $afterDnsHash=Save-StandaloneLabObservation $session AfterDns $post
 if($post.Assessment.Status -cne 'HEALTHY_OBSERVED'){throw 'Post-flush DNS not confirmed'}
 Add-StandaloneLabEvent $session POST_VERIFIED ('AfterSHA256='+$e.Sha256+'; AfterDnsSHA256='+$afterDnsHash)
 Add-StandaloneLabEvent $session COMMIT 'Laboratory observation only; independent native verification pending'
 Write-Host 'STANDALONE_DNS_REVIEW; command reported and DNS observed; RepairCertified=False; UnlockAuthorized=False. Preserve evidence and restore snapshot.';exit 21
}catch{
 Write-Host ('BLOCKED_OR_REVIEW: '+$_.Exception.Message)
 if($null -ne $session){try{if($intent){if($reported){Add-StandaloneLabEvent $session POST_UNCONFIRMED $_.Exception.Message}else{Add-StandaloneLabEvent $session COMMAND_FAILED $_.Exception.Message};Add-StandaloneLabEvent $session STOP_PARTIAL}else{Add-StandaloneLabEvent $session BLOCKED $_.Exception.Message}}catch{Write-Host 'Journal incomplete; do not unlock.'};Write-Host 'Retain Active.session. Preserve evidence and restore snapshot.'}
 exit 2
}
