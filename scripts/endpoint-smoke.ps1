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
