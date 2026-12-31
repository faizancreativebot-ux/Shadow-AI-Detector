# Dedicated disposable GitHub-hosted Windows runner only. Never distributed
# with the product. Uses one synthetic file and loopback sockets.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'Requires disposable hosted Windows CI'}
$root=Join-Path $env:RUNNER_TEMP ('shadow-fixture-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $root)
$backup=Join-Path $root 'audit-policy.csv'
$folder=Join-Path $root 'protected'
[void](New-Item -ItemType Directory -Path $folder)
$file=Join-Path $folder 'synthetic.txt'
[IO.File]::WriteAllText($file,'synthetic fixture only')
$policy=Join-Path $env:SystemRoot 'System32\auditpol.exe'
$backedUp=$false;$listener=$null;$client=$null;$server=$null;$helper=$null
try{
    & $policy /backup "/file:$backup" | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Audit policy backup failed'}
    $backedUp=$true
    # Enable successful file access auditing only in this disposable test job.
    & $policy /set '/subcategory:File System' /success:enable | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Fixture audit policy setup failed'}
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=Get-Acl -LiteralPath $file -Audit
    $rule=[Security.AccessControl.FileSystemAuditRule]::new($sid,[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AuditFlags]::Success)
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $file -AclObject $acl
    if([IO.File]::ReadAllText($file) -ne 'synthetic fixture only'){throw 'Fixture read failed'}
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start()
    $port=([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $client=[Net.Sockets.TcpClient]::new()
    $client.Connect([Net.IPAddress]::Loopback,$port)
    $server=$listener.AcceptTcpClient()
    $exe=[IO.Path]::GetFileName((Get-Process -Id $PID).Path)
    $helper=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe') -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 40' -PassThru -WindowStyle Hidden
    $collector=Join-Path $PSScriptRoot '../src/endpoint/Inspect.ps1'
    $result=$null;$matches=@()
    for($attempt=0;$attempt -lt 3;$attempt++){
        $raw=& $collector -ProcessName $exe -IncludeEvents -IncludeNetwork -IncludeDescendants -Minutes 2 -MaxEvents 2000 -ProtectedFolder $folder
        $result=$raw|ConvertFrom-Json
        $matches=@($result.events|Where-Object{$_.processId -eq $PID -and $_.source -eq 'Security' -and $_.signal -eq 'audited-file-read-or-list' -and $_.category -eq 'custom-folder-1'})
        if($matches.Count){break}
        Start-Sleep -Seconds 2
    }
    if(-not $matches.Count){
        # Diagnostics report only boolean matches against the synthetic fixture.
        $own=@($result.processes|Where-Object{$_.processId -eq $PID})
        $rawEvents=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=(Get-Date).AddMinutes(-2)} -MaxEvents 50 -ErrorAction SilentlyContinue)
        foreach($rec in $rawEvents){
            try{
                [xml]$xml=$rec.ToXml();$fields=@{}
                foreach($field in @($xml.Event.EventData.Data)){
                    if($field -is [System.Xml.XmlElement] -and $field.HasAttribute('Name')){$fields[$field.GetAttribute('Name')]=$field.InnerText}
                }
                $n=0;try{$n=[Convert]::ToUInt32(([string]$fields['ProcessId']).Replace('0x',''),16)}catch{}
                Write-Output ('Fixture diagnostics: '+([pscustomobject]@{
                    currentProcessInInventory=($own.Count -gt 0)
                    matchesFixturePath=([string]$fields['ObjectName'] -ieq $file)
                    syntheticObjectName=if(([string]$fields['ObjectName']).Contains((Split-Path -Leaf $root))){[string]$fields['ObjectName']}else{'not-fixture'}
                    expectedSyntheticPath=$file
                    matchesProcessPath=([string]$fields['ProcessName'] -ieq (Get-Process -Id $PID).Path)
                    matchesPid=($n -eq $PID)
                    matchesSid=([string]$fields['SubjectUserSid'] -eq $sid.Value)
                    fileObject=([string]$fields['ObjectType'] -eq 'File')
                    accessMask=[string]$fields['AccessMask']
                }|ConvertTo-Json -Compress))
            }finally{$rec.Dispose()}
        }
        $state=@($result.coverage|Where-Object{$_.source -eq 'Security'})[0]
        throw ('Actual audited read not detected. Source status: '+$state.status+'; examined: '+$state.recordsExamined)
    }
    if(-not @($result.processes|Where-Object{$_.processId -eq $helper.Id -and $_.parentHint -eq $PID -and $_.identity -eq 'lineage-hint-current-user'}).Count){throw 'Actual child process lineage not detected'}
    if(-not @($result.connections|Where-Object{$_.processId -eq $PID -and $_.category -eq 'loopback' -and $_.remotePort -eq $port}).Count){throw 'Actual loopback socket not detected'}
    if(-not @($result.assessment|Where-Object{$_.app -eq 'User selected application' -and $_.status -in @('review-observed-access','review-correlation')}).Count){throw 'Observed access did not reach decision engine'}
    if($raw.Contains('synthetic.txt') -or $raw.Contains('synthetic fixture only') -or $raw.Contains('127.0.0.1')){throw 'Raw fixture metadata leaked'}
    Write-Output 'Actual Windows 4663 audited synthetic read, child process lineage, loopback TCP observation, review state and metadata minimization passed.'
}finally{
    if($helper -and -not $helper.HasExited){Stop-Process -Id $helper.Id -ErrorAction SilentlyContinue}
    if($server){$server.Dispose()}
    if($client){$client.Dispose()}
    if($listener){$listener.Stop()}
    if($backedUp){
        & $policy /restore "/file:$backup" | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Disposable runner audit restoration failed'}
    }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
}
