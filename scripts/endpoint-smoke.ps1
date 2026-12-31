$ErrorActionPreference='Stop'
# No event collection or audit changes on CI. Inspect our own explicitly selected
# PowerShell executable in the actual Windows environment.
$exe=[IO.Path]::GetFileName((Get-Process -Id $PID).Path)
$result=& (Join-Path $PSScriptRoot '../src/endpoint/Inspect.ps1') -ProcessName $exe | ConvertFrom-Json
if($result.type -ne 'shadow-ai-endpoint'){throw 'Invalid endpoint report'}
if(-not @($result.processes|Where-Object{$_.processId -eq $PID}).Count){throw 'Current process not found'}
if(@($result.events).Count -ne 0 -or @($result.connections).Count -ne 0){throw 'Optional collection ran without consent'}
if(@($result.coverage|Where-Object{$_.source -eq 'Security' -and $_.status -eq 'not-requested'}).Count -ne 1){throw 'Missing coverage state'}
Write-Output 'Actual Windows endpoint inventory smoke passed.'

# Exercise the real Windows event-reading and network snapshot code paths,
# without enabling audit policies or exporting runner telemetry.
$telemetry=& (Join-Path $PSScriptRoot '../src/endpoint/Inspect.ps1') -ProcessName $exe -IncludeEvents -IncludeNetwork -Minutes 1 -MaxEvents 10 | ConvertFrom-Json
foreach($source in @('Security','Sysmon','WMI','tcp-established')){
    $row=@($telemetry.coverage|Where-Object{$_.source -eq $source})
    if($row.Count -ne 1 -or $row[0].status -eq 'not-requested'){throw "Missing requested source state: $source"}
}
Write-Output 'Actual Windows optional telemetry paths returned explicit source states.'
