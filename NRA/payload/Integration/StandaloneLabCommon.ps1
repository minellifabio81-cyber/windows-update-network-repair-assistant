# Shared live guards for standalone VM trials. No network mutation.
function Assert-PendingClear {
 $info=New-Object -ComObject Microsoft.Update.SystemInfo -ErrorAction Stop
 if($info.RebootRequired -isnot [bool] -or $info.RebootRequired){throw 'Windows Update reboot pending or unknown'}
 $cbs='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
 foreach($p in @("$cbs\RebootPending","$cbs\RebootInProgress","$cbs\PackagesPending",'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){if(Test-Path -LiteralPath $p -ErrorAction Stop){throw ('Servicing pending: '+$p)}}
 $k=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
 try{foreach($n in @('PendingFileRenameOperations','PendingFileRenameOperations2')){$present=$k.GetValueNames() -contains $n;$kind=$null;$v=$null;if($present){$kind=$k.GetValueKind($n).ToString();$v=$k.GetValue($n)};$r=Get-PendingRenameValueStatus $n $present $kind $v;if(-not $r.Clear){throw ('PFRO '+$n+': '+$r.Status)}}}finally{$k.Dispose()}
}
function Get-VerifiedRestorePoint($Description){
 $points=@(Get-ComputerRestorePoint -ErrorAction Stop|Where-Object Description -ceq $Description)
 if($points.Count -ne 1 -or [long]$points[0].SequenceNumber -le 0){throw 'Restore point not uniquely verified'}
 $created=[Management.ManagementDateTimeConverter]::ToDateTime([string]$points[0].CreationTime)
 $age=([DateTime]::Now-$created).TotalMinutes;if($age -lt -5 -or $age -gt 1440){throw 'Restore point age invalid'}
 $points[0]
}
