# Explicit, foreground, read-only Windows privacy inspection. No elevation,
# installation, persistent service, audit-policy change or network transmission.
[CmdletBinding()]
param(
    [ValidateRange(1,60)][int]$Minutes=15,
    [ValidateRange(1,2000)][int]$MaxEvents=1000,
    [ValidateCount(0,20)][string[]]$ProcessName=@(),
    [ValidateCount(0,10)][string[]]$ProtectedFolder=@(),
    [switch]$IncludeEvents,
    [switch]$IncludeNetwork,
    [string]$ObservationKey='',
    [switch]$IncludeDescendants,
    [switch]$IncludeFingerprint
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
foreach($name in $ProcessName) {
    if($name -notmatch '^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,79}\.exe$'){throw 'Supply exact executable basenames only.'}
}
Import-Module (Join-Path $PSScriptRoot 'Privacy.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Intelligence.psm1') -Force
if(-not $ObservationKey){$ObservationKey=New-ObservationKey}
if(([Convert]::FromBase64String($ObservationKey)).Length -ne 32){throw 'Invalid observation key'}
$started=[datetime]::UtcNow
$owner=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$session=(Get-Process -Id $PID).SessionId
$nativeAvailable=$false;$driveCache=@{}
if($IncludeEvents -or $IncludeFingerprint){$nativeAvailable=Initialize-NativeSupport}
$processes=@{};$binaryCache=@{};$inventory=@();$installed=@();$coverage=@();$events=@();$connections=@()
$folders=@{}
foreach($folder in @(@('documents','MyDocuments'),@('desktop','DesktopDirectory'),@('pictures','MyPictures'))) {
    $path=[Environment]::GetFolderPath([Environment+SpecialFolder]$folder[1])
    if($path){$folders[$folder[0]]=$path}
}
$downloads=Join-Path $env:USERPROFILE 'Downloads'
$folders['downloads']=$downloads
$customIndex=0
foreach($folder in $ProtectedFolder){
    if($folder -notmatch '^[a-zA-Z]:\\' -or $folder.Contains('..') -or $folder.Contains('*') -or $folder.Contains('?')){throw 'Supply an absolute local folder path without wildcards.'}
    $customIndex++;$folders['custom-folder-'+$customIndex]=[IO.Path]::GetFullPath($folder)
}
if($IncludeEvents){
    foreach($category in @($folders.Keys)){$folders[$category]=@(Get-NativePathAliases ([string]$folders[$category]) $driveCache $nativeAvailable)}
}
$coverage+= [pscustomobject]@{source='native-path-mapping';status=if($nativeAvailable){'current-volume-aliases'}elseif($IncludeEvents -or $IncludeFingerprint){'unavailable'}else{'not-requested'};count=@($driveCache.Values|Where-Object{$_}).Count}
$coverage+= [pscustomobject]@{source='protected-folders';status=if($ProtectedFolder.Count){'standard-and-user-selected-folders'}else{'standard-folders-only'};count=$folders.Count}
$lineageTruncated=$false
try {
    $all=@(Get-CimInstance Win32_Process -Filter "SessionId = $session" -Property Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath -ErrorAction Stop)
    $unverified=0;$capped=$false;$descendantCount=0;$lineageTruncated=$false
    # First enumerate directly recognized processes, then optionally bounded,
    # current-user descendants. No command lines or process memory are read.
    $all=@($all|Sort-Object CreationDate,ProcessId)
    $passes=if($IncludeDescendants){5}else{1}
    for($pass=0;$pass -lt $passes;$pass++){
      foreach($p in $all) {
        if($processes.ContainsKey([string]$p.ProcessId)){continue}
        $depth=0
        $family=Get-AiFamily ([string]$p.Name) $ProcessName
        if($pass -eq 0){
            if(-not $family){continue}
            if($inventory.Count -ge 64){$capped=$true;break}
        }else{
            if($family){continue}
            $lineage=Resolve-LineageFamily $p $processes
            if(-not $lineage){continue}
            if($descendantCount -ge 64){$lineageTruncated=$true;break}
            $family=$lineage.app;$depth=$lineage.depth
        }
        try {
            $sid=Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop
            if($sid.ReturnValue -ne 0 -or $sid.Sid -ne $owner -or -not $p.ExecutablePath -or -not $p.CreationDate){$unverified++;continue}
            $time=([datetime]$p.CreationDate).ToUniversalTime()
            $instance=([string]$p.ProcessId)+':'+$time.Ticks
            $processes[[string]$p.ProcessId]=@{app=$family;path=[string]$p.ExecutablePath;pathAliases=@(Get-NativePathAliases ([string]$p.ExecutablePath) $driveCache ($nativeAvailable -and $IncludeEvents));started=$time;instance=$instance;processId=[uint32]$p.ProcessId;depth=$depth}
            $entry=[ordered]@{app=$family;executable=[string]$p.Name;processId=[uint32]$p.ProcessId;parentProcessId=[uint32]$p.ParentProcessId;parentHint=$null;started=$time.ToString('o');identity=if($depth){'lineage-hint-current-user'}else{'name-hint-current-user'};lineageDepth=$depth;fingerprint=$null;version=$null;publisher=$null;signatureStatus='not-requested';signatureCode=$null;metadataStatus='not-requested'}
            if($IncludeFingerprint){
                $cacheKey=[string]$p.ExecutablePath
                if(-not $binaryCache.ContainsKey($cacheKey) -and $binaryCache.Count -lt 8){
                    $binaryCache[$cacheKey]=Get-LocalBinaryMetadata $cacheKey $true $nativeAvailable
                }
                if($binaryCache.ContainsKey($cacheKey)){
                    $meta=$binaryCache[$cacheKey];$entry.fingerprint=$meta.fingerprint;$entry.version=$meta.version;$entry.publisher=$meta.publisher;$entry.signatureStatus=$meta.signatureStatus;$entry.signatureCode=$meta.signatureCode;$entry.metadataStatus=$meta.metadataStatus
                }else{$entry.metadataStatus='unique-binary-limit'}
            }
            $inventory+= [pscustomobject]$entry
            if($depth){$descendantCount++}
        } catch {$unverified++}
    }
    }
    $coverage+= [pscustomobject]@{source='current-user-processes';status=if($capped){'process-limit-reached'}elseif($unverified){'partial-identity'}else{'snapshot-only'};count=$inventory.Count;unverified=$unverified}
} catch {$coverage+= [pscustomobject]@{source='current-user-processes';status='unavailable';count=0}}
$known=@{}
foreach($row in $inventory){$known[[string]$row.processId]=$row}
foreach($row in $inventory){$row.parentHint=Resolve-ParentHint $row $known}
$coverage+= [pscustomobject]@{source='process-lineage';status=if($IncludeDescendants){if($lineageTruncated){'descendant-limit-reached'}else{'bounded-current-user-descendant-hints'}}else{'recognized-process-parent-hints-only'};count=@($inventory|Where-Object{$null -ne $_.parentHint}).Count;descendants=@($inventory|Where-Object{$_.lineageDepth -gt 0}).Count}
if($IncludeFingerprint){
    $coverage+= [pscustomobject]@{source='executable-fingerprint';status='bounded-unique-binaries';count=@($binaryCache.Values|Where-Object{$_.fingerprint}).Count}
    $coverage+= [pscustomobject]@{source='offline-file-trust';status=if($nativeAvailable){'cache-only-best-effort'}else{'unavailable'};count=@($binaryCache.Values|Where-Object{$_.signatureStatus -eq 'offline-file-trust-valid'}).Count}
}else{$coverage+= [pscustomobject]@{source='executable-fingerprint';status='not-requested';count=0}}
# Installed application hints, not proof of running software or publisher identity.
try {
    $roots=@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach($root in $roots) {
        foreach($item in @(Get-ItemProperty -Path $root -Name DisplayName -ErrorAction SilentlyContinue)){
            if($item.PSObject.Properties['DisplayName']) {
                $family=Get-InstalledFamily ([string]$item.DisplayName)
                if($family){$installed+=$family}
            }
        }
    }
    $installed=@($installed|Sort-Object -Unique)
    $coverage+= [pscustomobject]@{source='uninstall-registry';status='best-effort-name-hints';count=$installed.Count}
} catch {$coverage+= [pscustomobject]@{source='uninstall-registry';status='unavailable';count=0}}
# Current-user AppX package name hints only. No all-users inventory or elevation.
try{
    $packages=@(Get-AppxPackage -ErrorAction Stop)
    $packageHints=@(foreach($package in $packages){Get-PackageFamily ([string]$package.Name)})
    $installed=@(@($installed)+@($packageHints)|Sort-Object -Unique)
    $coverage+= [pscustomobject]@{source='current-user-appx';status='best-effort-package-hints';count=@($packageHints|Sort-Object -Unique).Count}
}catch{$coverage+= [pscustomobject]@{source='current-user-appx';status='unavailable';count=0}}
try{
    $startHints=@(foreach($entry in @(Get-StartApps -ErrorAction Stop)){Get-InstalledFamily ([string]$entry.Name)})
    $installed=@(@($installed)+@($startHints)|Sort-Object -Unique)
    $coverage+= [pscustomobject]@{source='current-user-start-apps';status='best-effort-display-name-hints';count=@($startHints|Sort-Object -Unique).Count}
}catch{$coverage+= [pscustomobject]@{source='current-user-start-apps';status='unavailable';count=0}}
if($IncludeNetwork) {
    try {
        foreach($c in @(Get-NetTCPConnection -State Established -ErrorAction Stop)){
            $key=[string]$c.OwningProcess
            if(-not $processes.ContainsKey($key)){continue}
            $p=$processes[$key]
            try {
                $current=Get-Process -Id $c.OwningProcess -ErrorAction Stop
                if([Math]::Abs(($current.StartTime.ToUniversalTime()-$p.started).TotalSeconds) -gt 1){continue}
                if($connections.Count -ge 2000){break}
                $remote=[string]$c.RemoteAddress
                $parsedAddress=$null
                if([Net.IPAddress]::TryParse($remote,[ref]$parsedAddress)){$remote=$parsedAddress.ToString()}
                $destinationToken=Get-ObservationToken $ObservationKey ('destination|'+$remote)
                $connectionToken=Get-ObservationToken $ObservationKey ('connection|'+$p.instance+'|'+$c.LocalAddress+'|'+$c.LocalPort+'|'+$remote+'|'+$c.RemotePort)
                $connections+= [pscustomobject]@{app=$p.app;processId=$c.OwningProcess;category=Get-AddressCategory $remote;remotePort=$c.RemotePort;destinationToken=$destinationToken;connectionToken=$connectionToken;serviceHint='unclassified';serviceAttribution='no-correlated-hostname';attribution='pid-start-snapshot'}
            }catch{}
        }
        $coverage+= [pscustomobject]@{source='tcp-established';status=if($connections.Count -ge 2000){'sample-limit-reached'}else{'snapshot-only'};count=$connections.Count}
    }catch{$coverage+= [pscustomobject]@{source='tcp-established';status='unavailable-or-empty';count=0}}
}else{$coverage+= [pscustomobject]@{source='tcp-established';status='not-requested';count=0}}
if($IncludeEvents) {
    $channels=@(
        @{name='Security';source='Security';ids=@(4663)},
        @{name='Security';source='Security-WFP';ids=@(5156)},
        @{name='Microsoft-Windows-Sysmon/Operational';source='Sysmon';ids=@(3,7,12,13,14,22)},
        @{name='Microsoft-Windows-WMI-Activity/Operational';source='WMI';ids=@(5858)}
    )
    foreach($channel in $channels) {
        $count=0;$matched=0;$status='unavailable';$parseErrors=0
        try {
            $log=Get-WinEvent -ListLog $channel.name -ErrorAction Stop
            if(-not $log.IsEnabled){$status='disabled'}
            else {
                $status='sampled-configuration-unknown'
                $filter=@{LogName=$channel.name;Id=$channel.ids;StartTime=$started.AddMinutes(-$Minutes).ToLocalTime();EndTime=$started.ToLocalTime()}
                try {
                    Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {
                        $record=$_
                        $count++
                        try {
                            [xml]$xml=$record.ToXml()
                            $data=@{}
                            foreach($field in @($xml.Event.EventData.Data)){
                                if($field -is [System.Xml.XmlElement] -and $field.HasAttribute('Name')){$data[$field.GetAttribute('Name')]=$field.InnerText}
                            }
                            $signal=Convert-PrivacyEvent $channel.source $record.Id $record.TimeCreated $data $processes $folders $owner $ObservationKey
                            if($signal){$events+=$signal;$matched++}
                        }catch{$parseErrors++}
                        finally{$record.Dispose()}
                    }
                }catch{
                    if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$status='no-matching-records-configuration-unknown'}
                    else{$status='unavailable-or-partial'}
                }
                if($count -ge $MaxEvents){$status='sample-limit-reached'}
                if($parseErrors){$status='partial-parse-errors'}elseif($count -gt 0 -and $matched -eq 0 -and $status -eq 'sampled-configuration-unknown'){$status='sampled-no-attributed-events'}
            }
        }catch{}
        $coverage+= [pscustomobject]@{source=$channel.source;status=$status;recordsExamined=$count;count=$matched;parseErrors=$parseErrors}
    }
}else{
    foreach($name in @('Security','Security-WFP','Sysmon','WMI')){$coverage+= [pscustomobject]@{source=$name;status='not-requested';count=0}}
}
# A process must still have the same creation time after collection. Drop stale
# PID correlations rather than claiming a process that has exited or been reused.
$valid=@{}
foreach($key in @($processes.Keys)) {
    try {
        $current=Get-Process -Id ([int]$key) -ErrorAction Stop
        if([Math]::Abs(($current.StartTime.ToUniversalTime()-$processes[$key].started).TotalSeconds) -le 1){$valid[$key]=$true}
    }catch{}
}
$events=@($events|Where-Object{$valid.ContainsKey([string]$_.processId)})
$connections=@($connections|Where-Object{$valid.ContainsKey([string]$_.processId)})
foreach($connection in $connections){$hint=Get-ConnectionServiceHint $connection $events;$connection.serviceHint=$hint.hint;$connection.serviceAttribution=$hint.attribution}
$alerts=@(Get-PrivacyAlerts $events)
$applications=@(Get-ProcessGroups $inventory)
$assessment=@(Get-PrivacyAssessment $inventory $events $alerts $coverage)
[pscustomobject]@{
    schemaVersion=1;type='shadow-ai-endpoint';mode='foreground-snapshot';collectedAt=$started.ToString('o')
    scope='current-user recognized or explicitly selected processes and optional bounded descendants; existing telemetry only'
    networkTokenScope='ephemeral keyed pseudonyms; comparable only within the same desktop session'
    installedHints=@($installed);applications=@($applications);assessment=@($assessment);processes=@($inventory);connections=@($connections);events=@($events);alerts=@($alerts);coverage=@($coverage)
    limitations=@('Name matches are not verified publisher identity.','No complete file-read or system-query visibility.','No data transmission confirmation.','No raw file paths, document content, registry values, command lines, usernames, DNS names or IP addresses in output.','No audit settings changed. Missing telemetry is not evidence of safety.')
}|ConvertTo-Json -Depth 8
