$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../src/endpoint/Privacy.psm1') -Force
function Assert($condition,[string]$message){if(-not $condition){throw $message}}
$start=[datetime]'2026-12-31T00:00:00Z'
$processes=@{'42'=@{app='Claude';path='C:\Apps\Claude.exe';started=$start;instance='42:instance'}}
$folders=@{documents='C:\User\Documents'}
$data=@{ProcessId='0x2a';ProcessName='C:\Apps\Claude.exe';SubjectUserSid='S-1-5-21-test';ObjectType='File';AccessMask='0x1';ObjectName='C:\User\Documents\private.txt'}
$read=Convert-PrivacyEvent Security 4663 ($start.AddSeconds(10)) $data $processes $folders 'S-1-5-21-test'
Assert ($read.signal -eq 'audited-file-read-or-list') 'Read signal missing'
Assert ($read.category -eq 'documents') 'Folder category missing'
Assert (-not (($read|ConvertTo-Json) -match 'private.txt|S-1-5-21-test|C:\\Apps')) 'Private metadata escaped'
Assert ($null -eq (Convert-PrivacyEvent Security 4663 ($start.AddSeconds(-1)) $data $processes $folders 'S-1-5-21-test')) 'Old PID matched'
Assert ($null -eq (Convert-PrivacyEvent Security 4663 $start $data $processes $folders 'different')) 'Other user matched'
$data.ObjectName='C:\User\Documents-other\file.txt'
Assert ($null -eq (Convert-PrivacyEvent Security 4663 $start $data $processes $folders 'S-1-5-21-test')) 'Folder prefix confused'
$data.ObjectName='C:\User\Documents\private.txt';$data.AccessMask='0x2'
Assert ($null -eq (Convert-PrivacyEvent Security 4663 $start $data $processes $folders 'S-1-5-21-test')) 'Write mistaken for read'
$net=Convert-PrivacyEvent Sysmon 3 ($start.AddSeconds(30)) @{ProcessId='42';Image='C:\Apps\Claude.exe';Initiated='true';DestinationIp='203.0.113.2'} $processes $folders 'S-1-5-21-test'
Assert ($net.signal -eq 'outbound-connection-observed') 'Connection missing'
Assert (@(Get-PrivacyAlerts @($read,$net)).Count -eq 1) 'Correlation missing'
$net.time=$start.AddMinutes(8).ToString('o')
Assert (@(Get-PrivacyAlerts @($read,$net)).Count -eq 0) 'Old activity correlated'
Assert ((Get-DnsCategory 'api.anthropic.com') -eq 'known-ai-domain') 'Domain missed'
Assert ((Get-DnsCategory 'anthropic.com.example.org') -eq 'other-domain') 'Lookalike domain matched'
Assert ((Get-AddressCategory '::ffff:127.0.0.1') -eq 'loopback') 'IPv6 mapping'
Assert ((Get-AddressCategory '192.168.1.5') -eq 'local-or-private') 'Private IP classification'
Assert ((Get-RegistryCategory '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography\MachineGuid') -eq 'device-identity') 'Registry category'
$wmi=Convert-PrivacyEvent WMI 5858 ($start.AddSeconds(12)) @{ClientProcessId='42';Operation='ExecQuery SELECT * FROM Win32_BIOS'} $processes $folders 'S-1-5-21-test'
Assert ($wmi.attribution -eq 'pid-time-only') 'WMI confidence overstated'
Assert ((Get-AiFamily 'claude.exe') -eq 'Claude') 'Catalog'
Assert ($null -eq (Get-AiFamily 'claude-fake.exe')) 'Name substring match'
Write-Output 'Endpoint synthetic evidence tests passed.'

$nativePath='\Device\HarddiskVolume4\User\Documents'
Assert ((Get-ObjectCategory ($nativePath+'\file.txt') @{documents=@('D:\User\Documents',$nativePath)}) -eq 'documents') 'Native volume path missed'
Assert ($null -eq (Get-ObjectCategory '\Device\HarddiskVolume5\User\Documents\file.txt' @{documents=@('D:\User\Documents',$nativePath)})) 'Unrelated volume matched'
$processes['42'].pathAliases=@('C:\Apps\Claude.exe','\Device\HarddiskVolume4\Apps\Claude.exe')
$wfp=Convert-PrivacyEvent Security-WFP 5156 ($start.AddSeconds(30)) @{ProcessID='42';Application='\Device\HarddiskVolume4\Apps\Claude.exe';Direction='%%14593';DestAddress='203.0.113.2'} $processes $folders 'S-1-5-21-test'
Assert ($wfp.signal -eq 'outbound-connection-permitted') 'WFP permitted connection missed'
Assert (@(Get-PrivacyAlerts @($read,$wfp)).Count -eq 0) 'Permitted connection mislabeled as observed transmission'
Write-Output 'Volume path and WFP permitted-connection tests passed.'
