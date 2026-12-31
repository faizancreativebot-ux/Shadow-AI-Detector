Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-ProcessGroups {
    param([object[]]$Rows)
    foreach($group in @($Rows|Group-Object app|Sort-Object Name)){
        $r=@($group.Group)
        $hashes=@($r|Where-Object{$_.fingerprint}|ForEach-Object{$_.fingerprint}|Sort-Object -Unique)
        $versions=@($r|Where-Object{$_.version}|ForEach-Object{$_.version}|Sort-Object -Unique)
        $publishers=@($r|Where-Object{$_.PSObject.Properties['publisher'] -and $_.publisher}|ForEach-Object{$_.publisher}|Sort-Object -Unique)
        $trust=@($r|Where-Object{$_.PSObject.Properties['signatureStatus']}|ForEach-Object{$_.signatureStatus}|Sort-Object -Unique)
        [pscustomobject]@{publishers=($publishers -join ', ');signatureStates=($trust -join ', ');app=$group.Name;processCount=$r.Count;distinctHashes=$hashes.Count;fingerprintedProcesses=@($r|Where-Object{$_.fingerprint}).Count;versions=($versions -join ', ');identity='family-name-hint';processIds=(@($r|ForEach-Object{$_.processId}) -join ', ')}
    }
}
function Resolve-ParentHint {
    param($Child,[hashtable]$Known)
    $key=[string]$Child.parentProcessId
    if($Known.ContainsKey($key)){
        $parent=$Known[$key]
        if($parent.processId -ne $Child.processId -and ([datetime]$parent.started) -le ([datetime]$Child.started)){
            return [uint32]$parent.processId
        }
    }
    return $null
}
function Resolve-LineageFamily {
    param($Child,[hashtable]$Known,[int]$MaxDepth=4)
    $key=[string]$Child.ParentProcessId
    if(-not $Known.ContainsKey($key)){return $null}
    $parent=$Known[$key]
    if([uint32]$Child.ProcessId -eq [uint32]$parent.processId -or
       -not $Child.CreationDate -or ([datetime]$parent.started).ToUniversalTime() -gt ([datetime]$Child.CreationDate).ToUniversalTime()){return $null}
    $depth=if($parent.ContainsKey('depth')){[int]$parent.depth+1}else{1}
    if($depth -gt $MaxDepth){return $null}
    return [pscustomobject]@{app=$parent.app;depth=$depth}
}
function Get-ConnectionServiceHint {
    param($Connection,[object[]]$Events)
    $candidates=@($Events|Where-Object{
        $_.PSObject.Properties['destinationToken'] -and $_.PSObject.Properties['remotePort'] -and
        $_.signal -eq 'outbound-connection-observed' -and $_.processId -eq $Connection.processId -and
        $_.destinationToken -eq $Connection.destinationToken -and $_.remotePort -eq $Connection.remotePort -and
        $_.destinationHint -ne 'unclassified'
    }|ForEach-Object{$_.destinationHint}|Sort-Object -Unique)
    if($candidates.Count -eq 1){return [pscustomobject]@{hint=$candidates[0];attribution='same-process-ip-port-event-hint'}}
    if($candidates.Count -gt 1){return [pscustomobject]@{hint='ambiguous';attribution='conflicting-event-hints'}}
    return [pscustomobject]@{hint='unclassified';attribution='no-correlated-hostname'}
}
function Initialize-NativeSupport {
    if('ShadowAI.NativeSupport' -as [type]){return $true}
    $dll=Join-Path $PSScriptRoot 'native/ShadowAI.NativeSupport.dll'
    try{
        if(-not (Test-Path -LiteralPath $dll -PathType Leaf)){return $false}
        Add-Type -Path $dll -ErrorAction Stop
        return [bool]('ShadowAI.NativeSupport' -as [type])
    }catch{return $false}
}
function Get-NativePathAliases {
    param([string]$Path,[hashtable]$Cache,[bool]$Available)
    $Path
    if(-not $Available -or $Path -notmatch '^[a-zA-Z]:\\'){return}
    $drive=$Path.Substring(0,2)
    if(-not $Cache.ContainsKey($drive)){
        try{$Cache[$drive]=[ShadowAI.NativeSupport]::VolumePrefix($drive)}catch{$Cache[$drive]=$null}
    }
    if($Cache[$drive]){$Cache[$drive]+$Path.Substring(2)}
}
function Get-LocalBinaryMetadata {
    param([string]$Path,[bool]$Hash,[bool]$NativeAvailable=$false)
    $result=[ordered]@{fingerprint=$null;version=$null;signatureStatus='unavailable';publisher=$null;signatureCode=$null;metadataStatus='unavailable'}
    try{
        if($Path -notmatch '^[a-zA-Z]:\\'){return [pscustomobject]$result}
        $file=Get-Item -LiteralPath $Path -ErrorAction Stop
        if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 268435456){return [pscustomobject]$result}
        if(([IO.DriveInfo]::new($file.FullName.Substring(0,3))).DriveType -ne [IO.DriveType]::Fixed){return [pscustomobject]$result}
        $dir=$file.Directory
        while($dir){if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){return [pscustomobject]$result};$dir=$dir.Parent}
        $version=[string]$file.VersionInfo.FileVersion
        if($version -match '^[0-9][0-9. ,]{0,63}$'){$result.version=$version}
        if($Hash){$result.fingerprint=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
        if($NativeAvailable){
            $trust=[ShadowAI.NativeSupport]::VerifyFile($file.FullName)
            $result.signatureStatus=$trust.Status;$result.publisher=$trust.Publisher;$result.signatureCode=$trust.Code
        }
        $after=Get-Item -LiteralPath $file.FullName -ErrorAction Stop
        if($after.Length -ne $file.Length -or $after.LastWriteTimeUtc -ne $file.LastWriteTimeUtc){return [pscustomobject]@{fingerprint=$null;version=$null;signatureStatus='unavailable';publisher=$null;signatureCode=$null;metadataStatus='changed-during-read'}}
        $result.metadataStatus='on-disk-metadata-only'
    }catch{$result.fingerprint=$null;$result.publisher=$null;$result.signatureStatus='unavailable';$result.signatureCode=$null;$result.metadataStatus='unavailable'}
    return [pscustomobject]$result
}
function Get-PackageFamily {
    param([string]$Name)
    # Package identifiers are hints, not validated publisher identity.
    switch -Regex ($Name){
        '^OpenAI\.ChatGPT(?:-Desktop)?$' {return 'ChatGPT'}
        '^Anthropic(?:PBC)?\.Claude(?:-Desktop)?$' {return 'Claude'}
        '^Microsoft\.Copilot$' {return 'Microsoft Copilot'}
        '^OpenAI\.Codex$' {return 'Codex'}
        default {return $null}
    }
}
function Get-DestinationHint {
    param([string]$Name)
    $n=$Name.TrimEnd('.').ToLowerInvariant()
    $map=[ordered]@{'openai.com'='OpenAI';'chatgpt.com'='OpenAI';'anthropic.com'='Anthropic';'claude.ai'='Anthropic';'cursor.com'='Cursor';'windsurf.com'='Windsurf';'perplexity.ai'='Perplexity';'ollama.com'='Ollama';'lmstudio.ai'='LM Studio';'copilot.microsoft.com'='Microsoft Copilot';'generativelanguage.googleapis.com'='Google'}
    foreach($domain in $map.Keys){
        if($n -eq $domain -or $n.EndsWith('.'+$domain,[StringComparison]::Ordinal)){return $map[$domain]}
    }
    return 'unclassified'
}
function Get-PrivacyAssessment {
    param([object[]]$Processes,[object[]]$Events,[object[]]$Alerts,[object[]]$Coverage)
    $missing=@($Coverage|Where-Object{$_.source -in @('Security','Sysmon','WMI') -and $_.status -notin @('sampled-configuration-unknown','sampled-no-attributed-events')})
    foreach($group in @($Processes|Group-Object app|Sort-Object Name)){
        $app=$group.Name
        $e=@($Events|Where-Object{$_.app -eq $app})
        $a=@($Alerts|Where-Object{$_.app -eq $app})
        $reads=@($e|Where-Object{$_.signal -in @('audited-file-read-or-list','audited-registry-query')})
        $diagnostics=@($e|Where-Object{$_.signal -eq 'wmi-error-diagnostic'})
        $unsigned=@($e|Where-Object{$_.signal -eq 'module-load-observed' -and $_.category -eq 'reported-unsigned'})
        $status='insufficient-telemetry';$reason='No attributed evidence in the available sample; safety is unknown.';$action='Review source coverage and use authorized test telemetry.'
        if($a.Count){$status='review-correlation';$reason='Audited access preceded an initiated connection for the same observed process.';$action='Review the activity with the application owner; disclosure is not confirmed.'}
        elseif($reads.Count){$status='review-observed-access';$reason='Audited protected-location access or categorized registry query observed.';$action='Determine whether the activity matches an authorized task.'}
        elseif($unsigned.Count){$status='review-module-hint';$reason='A module was reported unsigned by existing telemetry.';$action='Verify the module using authorized security tooling.'}
        elseif($diagnostics.Count){$status='diagnostic-only';$reason='A WMI error diagnostic was associated by PID and time only.';$action='Do not treat this as a successful query; seek corroborating evidence.'}
        elseif($e.Count){$status='observations-only';$reason='Attributed events were observed; no review rule matched.';$action='Review scope and coverage; no safety verdict.'}
        [pscustomobject]@{app=$app;status=$status;reason=$reason;action=$action;eventCount=$e.Count;correlationCount=$a.Count;coverageGaps=$missing.Count;confidence='bounded-observation';disclosure='not-established'}
    }
}
function Compare-ObservedSnapshots {
    param($Previous,$Current)
    if($null -eq $Previous){return}
    # Only positive changes, never interpret missing data as proof of termination.
    foreach($group in @($Current.applications)){
        $old=@($Previous.applications|Where-Object{$_.app -eq $group.app})
        if(-not $old.Count){[pscustomobject]@{app=$group.app;signal='newly-observed-family';detail='Not seen in preceding sample; not proof of installation.'}}
        $prior=@($Previous.processes|Where-Object{$_.app -eq $group.app -and $_.fingerprint}|ForEach-Object{$_.fingerprint}|Sort-Object -Unique)
        $now=@($Current.processes|Where-Object{$_.app -eq $group.app -and $_.fingerprint}|ForEach-Object{$_.fingerprint}|Sort-Object -Unique)
        if($prior.Count -and @($now|Where-Object{$_ -notin $prior}).Count){
            [pscustomobject]@{app=$group.app;signal='newly-observed-binary-hash';detail='Compare with authorized update records; not proof of tampering.'}
        }
    }
    foreach($group in @($Current.events|Where-Object{$_.attribution -eq 'pid-image-start'}|Group-Object app,signal,category)){
        $e=$group.Group[0]
        if(-not @($Previous.events|Where-Object{$_.app -eq $e.app -and $_.signal -eq $e.signal -and $_.category -eq $e.category -and $_.attribution -eq 'pid-image-start'}).Count){
            [pscustomobject]@{app=$e.app;signal='newly-observed-event-category';detail=($e.signal+' / '+$e.category+'; sample coverage may have changed.')}
        }
    }
}
function New-ObservationKey {
    $bytes=New-Object byte[] 32
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try{$rng.GetBytes($bytes);return [Convert]::ToBase64String($bytes)}finally{$rng.Dispose()}
}
function Get-ObservationToken {
    param([string]$Key,[string]$Value)
    $bytes=[Convert]::FromBase64String($Key)
    if($bytes.Length -ne 32){throw 'Invalid observation key'}
    $hmac=[Security.Cryptography.HMACSHA256]::new($bytes)
    try{return ([BitConverter]::ToString($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value)))).Replace('-','').ToLowerInvariant()}finally{$hmac.Dispose()}
}
function Update-NetworkHistory {
    param([hashtable]$History,[object[]]$Connections,[datetime]$Time)
    # bounded session-only history; observations do not prove socket continuity.
    foreach($c in $Connections){
        $key=[string]$c.connectionToken
        if(-not $History.ContainsKey($key)){
            if($History.Count -ge 4000){continue}
            $History[$key]=[pscustomobject]@{app=$c.app;connectionToken=$key;destinationToken=$c.destinationToken;category=$c.category;remotePort=$c.remotePort;firstSeen=$Time.ToString('o');lastSeen=$Time.ToString('o');observations=0;observedSpanSeconds=0}
        }
        $row=$History[$key];$row.lastSeen=$Time.ToString('o');$row.observations++
        $row.observedSpanSeconds=[Math]::Max(0,[int]($Time-([datetime]$row.firstSeen)).TotalSeconds)
    }
}
function Compare-NetworkObservations {
    param($Previous,$Current)
    if($null -eq $Previous){return}
    $priorCoverage=@($Previous.coverage|Where-Object{$_.source -eq 'tcp-established' -and $_.status -eq 'snapshot-only'})
    $nextCoverage=@($Current.coverage|Where-Object{$_.source -eq 'tcp-established' -and $_.status -eq 'snapshot-only'})
    if(-not $priorCoverage.Count -or -not $nextCoverage.Count){return}
    foreach($group in @($Current.connections|Group-Object app,destinationToken)){
        $c=$group.Group[0]
        if(-not @($Previous.connections|Where-Object{$_.app -eq $c.app}).Count){continue}
        if(-not @($Previous.connections|Where-Object{$_.app -eq $c.app -and $_.destinationToken -eq $c.destinationToken}).Count){
            [pscustomobject]@{app=$c.app;signal='newly-observed-destination';detail='New destination token compared with preceding TCP sample; not a malicious destination verdict.'}
        }
    }
}
Export-ModuleMember -Function Resolve-LineageFamily,Get-ConnectionServiceHint,Initialize-NativeSupport,Get-NativePathAliases,Get-ProcessGroups,Resolve-ParentHint,Get-LocalBinaryMetadata,Get-PackageFamily,Get-DestinationHint,Get-PrivacyAssessment,Compare-ObservedSnapshots,New-ObservationKey,Get-ObservationToken,Update-NetworkHistory,Compare-NetworkObservations
