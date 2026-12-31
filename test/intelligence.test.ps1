$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../src/endpoint/Intelligence.psm1') -Force
function Assert($condition,[string]$message){if(-not $condition){throw $message}}
$rows=@(
 [pscustomobject]@{app='Claude';processId=10;parentProcessId=1;started='2026-01-01T00:00:00Z';fingerprint='abc';version='1.0'},
 [pscustomobject]@{app='Claude';processId=11;parentProcessId=10;started='2026-01-01T00:00:01Z';fingerprint='abc';version='1.0'}
)
$groups=@(Get-ProcessGroups $rows)
Assert ($groups.Count -eq 1 -and $groups[0].processCount -eq 2 -and $groups[0].distinctHashes -eq 1) 'Grouping or hash deduplication failed'
Assert ((Resolve-ParentHint $rows[1] @{'10'=$rows[0]}) -eq 10) 'Parent missed'
$rows[0].started='2026-01-02T00:00:00Z'
Assert ($null -eq (Resolve-ParentHint $rows[1] @{'10'=$rows[0]})) 'Reused parent PID accepted'
Assert ((Get-PackageFamily 'OpenAI.ChatGPT-Desktop') -eq 'ChatGPT') 'Package hint missed'
Assert ($null -eq (Get-PackageFamily 'Other.OpenAI.ChatGPT')) 'Lookalike package accepted'
Assert ((Get-DestinationHint 'api.anthropic.com.') -eq 'Anthropic') 'Destination hint missed'
Assert ((Get-DestinationHint 'anthropic.com.example.org') -eq 'unclassified') 'Lookalike destination accepted'
$coverage=@([pscustomobject]@{source='Sysmon';status='unavailable'})
$r=@(Get-PrivacyAssessment $rows @() @() $coverage)
Assert ($r[0].status -eq 'insufficient-telemetry' -and $r[0].disclosure -eq 'not-established') 'No evidence interpreted as safe'
$event=[pscustomobject]@{app='Claude';signal='wmi-error-diagnostic';category='hardware-query-diagnostic';attribution='pid-time-only'}
$r=@(Get-PrivacyAssessment $rows @($event) @() $coverage)
Assert ($r[0].status -eq 'diagnostic-only') 'Weak diagnostic overstated'
$alert=[pscustomobject]@{app='Claude'}
$r=@(Get-PrivacyAssessment $rows @() @($alert) $coverage)
Assert ($r[0].status -eq 'review-correlation' -and $r[0].disclosure -eq 'not-established') 'Correlation overstated'
$old=[pscustomobject]@{applications=$groups;processes=@($rows|ForEach-Object{$_|Select-Object *});events=@()}
$rows[1].fingerprint='def'
$new=[pscustomobject]@{applications=@(Get-ProcessGroups $rows);processes=$rows;events=@($event)}
$delta=@(Compare-ObservedSnapshots $old $new)
Assert ($delta.Count -eq 1 -and $delta[0].signal -eq 'newly-observed-binary-hash') 'Baseline drift or diagnostic false positive'
Write-Output 'Application intelligence and privacy decision tests passed.'

$key=New-ObservationKey
$token=Get-ObservationToken $key 'destination|192.0.2.1'
Assert ($token -eq (Get-ObservationToken $key 'destination|192.0.2.1')) 'Unstable token'
Assert ($token -ne (Get-ObservationToken (New-ObservationKey) 'destination|192.0.2.1')) 'Token correlates across keys'
$h=@{};$time=[datetime]'2026-01-01T00:00:00Z'
$c=[pscustomobject]@{app='Claude';connectionToken='socket';destinationToken=$token;category='non-private-address';remotePort=443}
Update-NetworkHistory $h @($c) $time
Update-NetworkHistory $h @($c) ($time.AddSeconds(30))
Assert ($h.socket.observedSpanSeconds -eq 30 -and $h.socket.observations -eq 2) 'Network history incorrect'
$cov=@([pscustomobject]@{source='tcp-established';status='snapshot-only'})
$prev=[pscustomobject]@{connections=@($c|Select-Object *);coverage=$cov}
$c.destinationToken='new'
$curr=[pscustomobject]@{connections=@($c);coverage=$cov}
Assert (@(Compare-NetworkObservations $prev $curr).Count -eq 1) 'Destination change missed'
$curr.coverage=@([pscustomobject]@{source='tcp-established';status='unavailable'})
Assert (@(Compare-NetworkObservations $prev $curr).Count -eq 0) 'Incomplete sample treated as baseline'
Write-Output 'Network token, observation history and novelty tests passed.'

$parent=@{app='Claude';processId=10;started=[datetime]'2026-01-01T00:00:00Z';depth=0}
$child=[pscustomobject]@{ProcessId=11;ParentProcessId=10;CreationDate=[datetime]'2026-01-01T00:00:01Z'}
Assert ((Resolve-LineageFamily $child @{'10'=$parent}).depth -eq 1) 'Child lineage missed'
$parent.depth=4
Assert ($null -eq (Resolve-LineageFamily $child @{'10'=$parent})) 'Depth cap ignored'
$parent.depth=0;$child.CreationDate=[datetime]'2025-01-01T00:00:00Z'
Assert ($null -eq (Resolve-LineageFamily $child @{'10'=$parent})) 'PID reuse accepted'
$conn=[pscustomobject]@{processId=42;destinationToken='token';remotePort=443}
$event=[pscustomobject]@{processId=42;destinationToken='token';remotePort=443;signal='outbound-connection-observed';destinationHint='Anthropic'}
Assert ((Get-ConnectionServiceHint $conn @($event)).hint -eq 'Anthropic') 'Correlated service hint missed'
$event.processId=43
Assert ((Get-ConnectionServiceHint $conn @($event)).hint -eq 'unclassified') 'Other process hostname attributed'
$event.processId=42;$event.remotePort=80
Assert ((Get-ConnectionServiceHint $conn @($event)).hint -eq 'unclassified') 'Other port hostname attributed'
Write-Output 'Bounded lineage and service attribution tests passed.'
