$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$native=Join-Path $root 'src/endpoint/native'
$compiler=Join-Path $env:SystemRoot 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
if(-not (Test-Path -LiteralPath $compiler)){throw 'Windows .NET Framework compiler missing'}
$out=Join-Path $native 'ShadowAI.NativeSupport.dll'
& $compiler /nologo /target:library /optimize+ "/out:$out" (Join-Path $native 'NativeSupport.cs') (Join-Path $native 'HistoryStore.cs')
if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $out)){throw 'Native support compilation failed'}
Add-Type -Path $out -ErrorAction Stop
$drive=[IO.Path]::GetPathRoot($env:SystemRoot).Substring(0,2)
if([ShadowAI.NativeSupport]::VolumePrefix($drive) -notmatch '^\\Device\\HarddiskVolume[0-9]+$'){throw 'Native volume mapping failed'}
if($null -ne [ShadowAI.NativeSupport]::VolumePrefix('invalid')){throw 'Invalid drive accepted'}
$unsigned=[ShadowAI.NativeSupport]::VerifyFile($out)
if($unsigned.Status -ne 'no-file-signature-evidence'){throw ('Unsigned library trust check unexpected: '+$unsigned.Status)}
$signed=[ShadowAI.NativeSupport]::VerifyFile((Join-Path $env:SystemRoot 'System32/notepad.exe'))
if($signed.Status -notin @('offline-file-trust-valid','offline-trust-not-established','no-file-signature-evidence')){throw 'System file trust check unavailable'}
Write-Output ('Native support compiled; actual volume mapping and unsigned file rejection passed. System file status: '+$signed.Status)
