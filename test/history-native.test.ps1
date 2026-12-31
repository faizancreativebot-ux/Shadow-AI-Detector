$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP ('shadow-history-'+[guid]::NewGuid().ToString('N'))
$path=Join-Path $root 'history.sqlite'
Add-Type -Path (Join-Path $PSScriptRoot '../src/endpoint/native/ShadowAI.NativeSupport.dll')
try{
    if(@([ShadowAI.HistoryStore]::Read($path)).Count -ne 0 -or (Test-Path -LiteralPath $root)){throw 'Read created storage without opt-in'}
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $result=[ShadowAI.HistoryStore]::Add($path,$now,2,5,3,4,1)
    if(@($result).Count -ne 1 -or $result[0].apps -ne 2 -or $result[0].alerts -ne 1){throw 'Actual SQLite insert/read failed'}
    for($j=0;$j -lt 201;$j++){[void][ShadowAI.HistoryStore]::Add($path,$now,2,5,3,4,1)}
    if(@([ShadowAI.HistoryStore]::Read($path)).Count -ne 200){throw 'Persistent retention cap failed'}
    [ShadowAI.HistoryStore]::Clear($path)
    if(@([ShadowAI.HistoryStore]::Read($path)).Count -ne 0){throw 'Persistent clear failed'}
    $bad=Join-Path $root 'unrelated.sqlite'
    [IO.File]::WriteAllText($bad,'unrelated')
    $rejected=$false;try{[void][ShadowAI.HistoryStore]::Add($bad,$now,1,1,1,1,1)}catch{$rejected=$true}
    if(-not $rejected -or [IO.File]::ReadAllText($bad) -ne 'unrelated'){throw 'Unrelated storage was modified'}
    Write-Output 'Actual system SQLite history: opt-in creation, insert, reopen, retention cap, clear and unrelated-file rejection passed.'
}finally{if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}}
