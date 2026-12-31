# CI fixture only. Never distributed.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'Disposable hosted Windows only'}
$root=Join-Path $env:RUNNER_TEMP ('shadow-compiled-audit-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $root)
$folder=Join-Path $root 'protected'
[void](New-Item -ItemType Directory -Path $folder)
$file=Join-Path $folder 'synthetic.txt'
[IO.File]::WriteAllText($file,'synthetic fixture only')
$policy=Join-Path $env:SystemRoot 'System32/auditpol.exe'
$backup=Join-Path $root 'audit-policy.csv'
$backedUp=$false
try{
 & $policy /backup "/file:$backup" | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Backup failed'}
 $backedUp=$true
 & $policy /set '/subcategory:File System' /success:enable | Out-Null
 if($LASTEXITCODE -ne 0){throw 'Audit setup failed'}
 $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $acl=Get-Acl -LiteralPath $file -Audit
 $acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new($sid,[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AuditFlags]::Success))
 Set-Acl -LiteralPath $file -AclObject $acl
 dotnet run --project windows/Tests/Tests.csproj -c Release --no-build -- --audit-fixture $file
 if($LASTEXITCODE -ne 0){throw 'Compiled audit fixture failed'}
}finally{
 if($backedUp){& $policy /restore "/file:$backup" | Out-Null;if($LASTEXITCODE -ne 0){throw 'Audit restore failed'}}
 Remove-Item -LiteralPath $root -Recurse -Force
}
