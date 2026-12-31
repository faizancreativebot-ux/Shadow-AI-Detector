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
