Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:Families=@('Claude','ChatGPT','Cursor','Windsurf','Copilot','Ollama','LM Studio','Jan','Perplexity','Grok','Codex')
$script:Services=@('OpenAI','Anthropic','Cursor','Windsurf','Perplexity','Ollama','LM Studio','Microsoft Copilot','Google')
$script:SignalCategories=@{
 'Security|audited-file-read-or-list'=@('documents','desktop','pictures','downloads')
 'Security|audited-registry-query'=@('device-identity','security-configuration','network-configuration')
 'Security-WFP|outbound-connection-permitted'=@('loopback','local-or-private','non-private-address','special','unknown')
 'Sysmon|outbound-connection-observed'=@('loopback','local-or-private','non-private-address','special','unknown')
 'Sysmon|module-load-observed'=@('reported-signed','reported-unsigned','signature-unknown')
 'Sysmon|registry-change-observed'=@('device-identity','security-configuration','network-configuration')
 'Sysmon|dns-query-observed'=@('known-ai-domain','other-domain')
}
function Test-BaselineEventKey([string]$Key){
    $parts=$Key.Split('|')
    if($parts.Count -ne 3){return $false}
    $prefix=$parts[0]+'|'+$parts[1]
    return ($script:SignalCategories.ContainsKey($prefix) -and $parts[2] -in $script:SignalCategories[$prefix])
}
function Get-BaselineEventKey($Event){
    if($Event.attribution -ne 'pid-image-start'){return}
    $key=$Event.source+'|'+$Event.signal+'|'+$Event.category
    # Deliberately exclude WMI and custom-folder labels: they are weak or
    # cannot be compared across sessions without retaining sensitive paths.
    if(Test-BaselineEventKey $key){return $key}
}
function New-ReviewedBaseline($Report){
    if($Report.type -ne 'shadow-ai-endpoint' -or $Report.schemaVersion -ne 1){throw 'Invalid endpoint report'}
    $source=@($Report.coverage|Where-Object{$_.source -eq 'current-user-processes' -and $_.status -eq 'snapshot-only'})
    if(-not $source.Count){throw 'Capture requires a successful uncapped process snapshot'}
    $items=@(foreach($app in $script:Families){
        $rows=@($Report.processes|Where-Object{$_.app -eq $app})
        if(-not $rows.Count){continue}
        $hashes=@($rows|Where-Object{$_.fingerprint -match '^[a-fA-F0-9]{64}$'}|ForEach-Object{$_.fingerprint.ToLowerInvariant()}|Sort-Object -Unique)
        $events=@(foreach($e in @($Report.events|Where-Object{$_.app -eq $app})){Get-BaselineEventKey $e})
        $services=@($Report.connections|Where-Object{$_.app -eq $app -and $_.PSObject.Properties['serviceHint'] -and $_.serviceHint -in $script:Services -and $_.serviceAttribution -eq 'same-process-ip-port-event-hint'}|ForEach-Object{$_.serviceHint}|Sort-Object -Unique)
        [pscustomobject]@{app=$app;hashes=@($hashes);events=@($events|Sort-Object -Unique);services=@($services)}
    })
    if(-not $items.Count){throw 'No recognized application families to baseline'}
    return [pscustomobject]@{schemaVersion=1;type='shadow-ai-reviewed-baseline';capturedAt=([datetimeoffset]$Report.collectedAt).ToUniversalTime().ToString('o');applications=$items}
}
function Test-ReviewedBaseline($Baseline){
    if($null -eq $Baseline -or $Baseline -isnot [pscustomobject]){return $false}
    if(@($Baseline.PSObject.Properties.Name|Where-Object{$_ -notin @('schemaVersion','type','capturedAt','applications')}).Count){return $false}
    if(@($Baseline.PSObject.Properties).Count -ne 4){return $false}
    if($Baseline.schemaVersion -ne 1 -or $Baseline.type -ne 'shadow-ai-reviewed-baseline' -or $Baseline.capturedAt -isnot [string]){return $false}
    $date=[datetimeoffset]::MinValue
    if(-not [datetimeoffset]::TryParse($Baseline.capturedAt,[ref]$date)){return $false}
    if($Baseline.applications -isnot [array] -or $Baseline.applications.Count -lt 1 -or $Baseline.applications.Count -gt $script:Families.Count){return $false}
    $seen=@{}
    foreach($item in $Baseline.applications){
        if($item -isnot [pscustomobject] -or @($item.PSObject.Properties).Count -ne 4 -or
            @($item.PSObject.Properties.Name|Where-Object{$_ -notin @('app','hashes','events','services')}).Count){return $false}
        if($item.app -isnot [string] -or $item.app -notin $script:Families -or $seen.ContainsKey($item.app)){return $false}
        $seen[$item.app]=$true
        if($item.hashes -isnot [array] -or $item.hashes.Count -gt 128 -or $item.events -isnot [array] -or $item.events.Count -gt 64 -or $item.services -isnot [array] -or $item.services.Count -gt $script:Services.Count){return $false}
        foreach($hash in $item.hashes){if($hash -isnot [string] -or $hash -notmatch '^[a-fA-F0-9]{64}$'){return $false}}
        foreach($event in $item.events){if($event -isnot [string] -or $event.Length -gt 128 -or -not (Test-BaselineEventKey $event)){return $false}}
        foreach($service in $item.services){if($service -isnot [string] -or $service -notin $script:Services){return $false}}
    }
    return $true
}
function Import-ReviewedBaseline([string]$Path){
    if($Path -notmatch '^[a-zA-Z]:\\' -or ([IO.DriveInfo]::new($Path.Substring(0,3))).DriveType -ne [IO.DriveType]::Fixed){throw 'Select a fixed local file'}
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    if($file.PSIsContainer -or $file.Length -gt 262144 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid baseline file'}
    for($dir=$file.Directory;$dir;$dir=$dir.Parent){if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected baseline path'}}
    $stream=[IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -gt 262144){throw 'Baseline file too large'}
        $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true,4096,$true)
        try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
        if([Text.Encoding]::UTF8.GetByteCount($text) -gt 262144){throw 'Baseline file too large'}
        if((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')){$baseline=$text|ConvertFrom-Json -DateKind String -ErrorAction Stop}else{$baseline=$text|ConvertFrom-Json -ErrorAction Stop}
    }finally{$stream.Dispose()}
    if(-not (Test-ReviewedBaseline $baseline)){throw 'Invalid reviewed baseline schema'}
    return $baseline
}
function Compare-ReviewedBaseline($Baseline,$Report){
    if($null -eq $Baseline){return}
    if(-not (Test-ReviewedBaseline $Baseline)){throw 'Invalid reviewed baseline'}
    # Candidate reflects only positive observations. It need not match the
    # original audit configuration, and absence never implies permission.
    $current=New-ReviewedBaseline $Report
    foreach($app in $current.applications){
        $old=@($Baseline.applications|Where-Object{$_.app -eq $app.app})
        if(-not $old.Count){
            [pscustomobject]@{app=$app.app;signal='baseline-new-family';detail='Application family not in the reviewed sample; not a threat verdict.'}
            continue
        }
        if($old[0].hashes.Count -and @($app.hashes|Where-Object{$_ -notin $old[0].hashes}).Count){
            [pscustomobject]@{app=$app.app;signal='baseline-new-file-hash';detail='A file hash differs from the reviewed sample; check authorized updates.'}
        }
        foreach($event in $app.events){
            if($event -notin $old[0].events){[pscustomobject]@{app=$app.app;signal='baseline-new-event-category';detail=($event+'; sample coverage may differ.')}}
        }
        foreach($service in $app.services){
            if($service -notin $old[0].services){[pscustomobject]@{app=$app.app;signal='baseline-new-service-hint';detail=($service+'; a hostname hint is not authenticated destination identity.')}}
        }
    }
}
Export-ModuleMember -Function New-ReviewedBaseline,Test-ReviewedBaseline,Import-ReviewedBaseline,Compare-ReviewedBaseline
