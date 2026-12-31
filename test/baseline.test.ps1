$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../src/endpoint/Baseline.psm1') -Force
function Assert($condition,[string]$message){if(-not $condition){throw $message}}
$hash1='a'*64;$hash2='b'*64
$report=[pscustomobject]@{
 type='shadow-ai-endpoint';schemaVersion=1;collectedAt='2026-12-31T00:00:00Z'
 processes=@([pscustomobject]@{app='Claude';fingerprint=$hash1})
 events=@([pscustomobject]@{app='Claude';source='Security';signal='audited-file-read-or-list';category='custom-folder-1';attribution='pid-image-start'})
 connections=@()
 coverage=@([pscustomobject]@{source='current-user-processes';status='snapshot-only'})
}
$base=New-ReviewedBaseline $report
Assert (Test-ReviewedBaseline $base) 'Generated baseline invalid'
Assert ($base.applications[0].events.Count -eq 0) 'Custom scope leaked into cross-session baseline'
Assert (@(Compare-ReviewedBaseline $base $report).Count -eq 0) 'Identical baseline changed'
$report.processes[0].fingerprint=$hash2
$report.events=@([pscustomobject]@{app='Claude';source='Security';signal='audited-file-read-or-list';category='documents';attribution='pid-image-start'})
$change=@(Compare-ReviewedBaseline $base $report)
Assert ($change.Count -eq 2 -and $change.signal -contains 'baseline-new-file-hash' -and $change.signal -contains 'baseline-new-event-category') 'Reviewed baseline changes missing'
$bad=$base|ConvertTo-Json -Depth 6|ConvertFrom-Json
$bad.applications[0].events=@('Security|audited-file-read-or-list|C:\private.txt')
Assert (-not (Test-ReviewedBaseline $bad)) 'Raw path accepted in reviewed baseline'
$bad=$base|ConvertTo-Json -Depth 6|ConvertFrom-Json
$bad.applications[0].app='User selected application'
Assert (-not (Test-ReviewedBaseline $bad)) 'Ambiguous custom app accepted'
$root=Join-Path $env:RUNNER_TEMP ('shadow-baseline-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $root)
try{
 $path=Join-Path $root 'baseline.json'
 $base|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $path -Encoding UTF8
 $loaded=Import-ReviewedBaseline $path
 Assert ($loaded.applications[0].hashes[0] -eq $hash1) 'Baseline import failed'
 $bad|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $path -Encoding UTF8
 $rejected=$false;try{Import-ReviewedBaseline $path|Out-Null}catch{$rejected=$true}
 Assert $rejected 'Invalid baseline imported'
}finally{Remove-Item -LiteralPath $root -Recurse -Force}
Write-Output 'Reviewed baseline capture, comparison, scoped metadata and validated local import passed.'
