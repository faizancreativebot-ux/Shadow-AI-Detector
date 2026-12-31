# Native foreground WPF preview; no service or persistent monitoring.
[CmdletBinding()]
param([switch]$SmokeTest)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($env:OS -ne 'Windows_NT'){throw 'Windows is required.'}
if([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA'){throw 'Start with Windows PowerShell -STA.'}
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Windows.Forms
[xml]$xaml=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Window.xaml') -Raw -Encoding UTF8
$reader=[System.Xml.XmlNodeReader]::new($xaml)
try{$window=[Windows.Markup.XamlReader]::Load($reader)}finally{$reader.Close()}
$ui=@{}
foreach($name in @('BaselineStatus','CaptureBaselineButton','ImportBaselineButton','ExportBaselineButton','ClearBaselineButton','SavedHistoryGrid','SavedHistoryStatus','PersistOption','ClearHistoryButton','AppGrid','AssessmentGrid','ChangeGrid','ConnectionHistoryGrid','VersionLabel','SessionLabel','StatusLabel','InspectButton','StartButton','StopButton','ExportButton','ProcessCount','EventCount','ConnectionCount','AlertCount','InstalledLabel','CoverageGrid','ProcessGrid','EventGrid','NetworkGrid','AlertGrid','HistoryGrid','RepoPath','BrowseButton','ScanButton','ExportCodeButton','CodeStatus','CodeGrid','EventsOption','NetworkOption','HashOption','DescendantsOption','CustomProcess','ProtectedFolder','MinutesInput','IntervalInput')){
    $ui[$name]=$window.FindName($name)
    if($null -eq $ui[$name]){throw "Missing interface element: $name"}
}
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Import-Module (Join-Path $root 'src\endpoint\Intelligence.psm1') -Force
Import-Module (Join-Path $root 'src\endpoint\Baseline.psm1') -Force
$version=(Get-Content -LiteralPath (Join-Path $root 'package.json') -Raw|ConvertFrom-Json).version
$ui.VersionLabel.Text="v$version desktop preview"
$historyPath=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'ShadowAI Detector/history.sqlite'
$script:state=@{job=$null;kind='';monitor=$false;options=$null;next=[datetime]::MaxValue;deadline=[datetime]::MaxValue;latest=$null;code=$null;history=@();baseline=$null;networkHistory=@{};observationKey=(New-ObservationKey)}
function Set-Rows($control,$rows){$control.ItemsSource=@($rows)}
function Render-Endpoint($report){
    if($report.type -ne 'shadow-ai-endpoint' -or $report.schemaVersion -ne 1){throw 'Invalid endpoint report'}
    $previous=$script:state.latest
    $changes=@(Compare-ObservedSnapshots $previous $report)+@(Compare-NetworkObservations $previous $report)
    $reviewed=@()
    if($script:state.baseline){
        try{
            $reviewed=@(Compare-ReviewedBaseline $script:state.baseline $report)
            $ui.BaselineStatus.Text='Reviewed baseline active | '+$reviewed.Count+' positive changes; not proof of a threat.'
        }catch{$ui.BaselineStatus.Text='Baseline comparison unavailable for this snapshot.'}
    }
    $changes=@($changes)+@($reviewed)
    $report|Add-Member -NotePropertyName baselineChanges -NotePropertyValue @($reviewed) -Force
    foreach($assessment in @($report.assessment)){
        if($assessment.status -in @('insufficient-telemetry','observations-only') -and @($reviewed|Where-Object{$_.app -eq $assessment.app}).Count){
            $assessment.status='review-baseline-change'
            $assessment.reason='Positive difference from reviewed sample; telemetry gaps remain.'
            $assessment.action='Review authorized application updates and the Changes tab. No disclosure is established.'
        }
    }

    Update-NetworkHistory $script:state.networkHistory @($report.connections) ([datetime]$report.collectedAt)
    $script:state.latest=$report
    $ui.ProcessCount.Text=[string]@($report.applications).Count
    Set-Rows $ui.AppGrid $report.applications
    Set-Rows $ui.AssessmentGrid $report.assessment
    Set-Rows $ui.ChangeGrid $changes
    Set-Rows $ui.ConnectionHistoryGrid @($script:state.networkHistory.Values|Sort-Object lastSeen -Descending)
    $ui.EventCount.Text=[string]@($report.events).Count
    $ui.ConnectionCount.Text=[string]@($report.connections).Count
    $ui.AlertCount.Text=[string]@($report.alerts).Count
    $ui.InstalledLabel.Text='Installed application hints: '+$(if(@($report.installedHints).Count){$report.installedHints -join ', '}else{'none observed'})
    Set-Rows $ui.CoverageGrid $report.coverage
    Set-Rows $ui.ProcessGrid $report.processes
    Set-Rows $ui.EventGrid $report.events
    Set-Rows $ui.NetworkGrid $report.connections
    Set-Rows $ui.AlertGrid $report.alerts
    $summary=[pscustomobject]@{time=$report.collectedAt;apps=@($report.applications).Count;processes=@($report.processes).Count;events=@($report.events).Count;connections=@($report.connections).Count;alerts=@($report.alerts).Count}
    $script:state.history=@(@($summary)+@($script:state.history)|Select-Object -First 20)
    Set-Rows $ui.HistoryGrid $script:state.history
    if($script:state.options -and $script:state.options.persist){
        try{
            if(-not (Initialize-NativeSupport)){throw 'Native support unavailable'}
            $utc=([DateTimeOffset]([datetime]$report.collectedAt)).ToUnixTimeSeconds()
            $saved=@([ShadowAI.HistoryStore]::Add($historyPath,$utc,$summary.apps,$summary.processes,$summary.events,$summary.connections,$summary.alerts))
            Set-Rows $ui.SavedHistoryGrid $saved
            $ui.SavedHistoryStatus.Text='Local summaries retained: '+$saved.Count+' (maximum 200 and 30 days; pruned when storing).'
        }catch{$ui.SavedHistoryStatus.Text='Local storage unavailable; session-only history retained.'}
    }
    $ui.ExportButton.IsEnabled=$true
    $ui.CaptureBaselineButton.IsEnabled=$true
    $ui.StatusLabel.Text="Snapshot $($report.collectedAt) UTC. Coverage is limited; review source states."
    if(@($report.alerts).Count){$ui.StatusLabel.Text='Privacy review signals observed in latest snapshot. See Privacy alerts.'}
}
function Render-Code($report){
    if($report.schemaVersion -ne 1 -or $null -eq $report.coverage){throw 'Invalid code report'}
    $script:state.code=$report
    Set-Rows $ui.CodeGrid $report.findings
    $status=if($report.coverage.complete){'Completed within supported scope'}else{'INCOMPLETE'}
    $ui.CodeStatus.Text="$status | $($report.coverage.files) files | $(@($report.findings).Count) evidence rows. Observations only."
    $ui.ExportCodeButton.IsEnabled=$true
}
function Update-Controls {
    $busy=$null -ne $script:state.job
    $ui.InspectButton.IsEnabled=(-not $busy -and -not $script:state.monitor)
    $ui.StartButton.IsEnabled=(-not $busy -and -not $script:state.monitor)
    $ui.ScanButton.IsEnabled=(-not $busy -and -not $script:state.monitor)
    $ui.StopButton.IsEnabled=($busy -or $script:state.monitor)
    if($script:state.monitor){$ui.SessionLabel.Text='Monitoring active'}
    elseif($busy){$ui.SessionLabel.Text='Inspection in progress'}
    else{$ui.SessionLabel.Text='Monitoring stopped'}
}
function Read-Options {
    $minutes=0;$interval=0
    if(-not [int]::TryParse($ui.MinutesInput.Text,[ref]$minutes) -or $minutes -lt 1 -or $minutes -gt 60){throw 'Event window must be 1 to 60 minutes.'}
    if(-not [int]::TryParse($ui.IntervalInput.Text,[ref]$interval) -or $interval -lt 15 -or $interval -gt 300){throw 'Interval must be 15 to 300 seconds.'}
    $name=$ui.CustomProcess.Text.Trim()
    if($name -and $name -notmatch '^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,79}\.exe$'){throw 'Use an exact executable basename.'}
    $folder=$ui.ProtectedFolder.Text.Trim()
    if($folder -and ($folder -notmatch '^[a-zA-Z]:\\' -or $folder.Contains('..') -or $folder.Contains('*') -or $folder.Contains('?'))){throw 'Use an absolute local folder without wildcards.'}
    return @{minutes=$minutes;interval=$interval;name=$name;folder=$folder;events=[bool]$ui.EventsOption.IsChecked;network=[bool]$ui.NetworkOption.IsChecked;fingerprint=[bool]$ui.HashOption.IsChecked;descendants=[bool]$ui.DescendantsOption.IsChecked;persist=[bool]$ui.PersistOption.IsChecked}
}
function Start-Inspection($options) {
    if($null -ne $script:state.job){return}
    $script:state.options=$options
    $script:state.kind='endpoint'
    $script:state.job=Start-Job -ScriptBlock {
        param($collector,$o,$key)
        $ErrorActionPreference='Stop'
        $flags=@{Minutes=$o.minutes;MaxEvents=1000;IncludeEvents=$o.events;IncludeNetwork=$o.network;IncludeFingerprint=$o.fingerprint;IncludeDescendants=$o.descendants;ObservationKey=$key}
        if($o.name){$flags.ProcessName=@($o.name)}
        if($o.folder){$flags.ProtectedFolder=@($o.folder)}
        & $collector @flags
    } -ArgumentList (Join-Path $root 'src\endpoint\Inspect.ps1'),$options,$script:state.observationKey
    $script:state.deadline=[datetime]::UtcNow.AddSeconds(120)
    $ui.StatusLabel.Text='Collecting selected local telemetry...'
    Update-Controls
}
function Stop-Collection {
    $script:state.monitor=$false
    $script:state.next=[datetime]::MaxValue
    if($script:state.job){
        $job=$script:state.job;$script:state.job=$null
        try{Stop-Job -Job $job -ErrorAction SilentlyContinue}finally{Remove-Job -Job $job -Force -ErrorAction SilentlyContinue}
    }
    $ui.StatusLabel.Text='Stopped. Last successful snapshot remains visible.'
    Update-Controls
}
function Save-Report($report,$defaultName){
    if($null -eq $report){return}
    $dialog=[Microsoft.Win32.SaveFileDialog]::new()
    $dialog.Filter='JSON report (*.json)|*.json';$dialog.FileName=$defaultName;$dialog.OverwritePrompt=$true
    if($dialog.ShowDialog($window) -eq $true){
        # Write only to the explicitly chosen destination. No automatic log files.
        $report|ConvertTo-Json -Depth 12|Set-Content -LiteralPath $dialog.FileName -Encoding UTF8
        $ui.StatusLabel.Text='Report exported. Review sensitive metadata before sharing.'
    }
}
function Show-Problem([string]$message){
    [void][System.Windows.MessageBox]::Show($window,$message,'Shadow AI Detector',[System.Windows.MessageBoxButton]::OK,[System.Windows.MessageBoxImage]::Warning)
}
$ui.InspectButton.Add_Click({try{Start-Inspection (Read-Options)}catch{Show-Problem 'Inspection could not start. Check settings and PowerShell permissions.'}})
$ui.StartButton.Add_Click({
    try{
        $options=Read-Options
        $script:state.options=$options;$script:state.monitor=$true
        Start-Inspection $options
    }catch{$script:state.monitor=$false;Update-Controls;Show-Problem 'Monitoring could not start. Check settings.'}
})
$ui.StopButton.Add_Click({Stop-Collection})
$ui.CaptureBaselineButton.Add_Click({
    if($script:state.job -or $script:state.monitor){Show-Problem 'Stop monitoring before capturing a reviewed baseline.';return}
    if([System.Windows.MessageBox]::Show($window,'Use this sampled evidence as a reviewed comparison reference? It does not approve applications or establish safety.','Shadow AI Detector',[System.Windows.MessageBoxButton]::YesNo) -ne [System.Windows.MessageBoxResult]::Yes){return}
    try{
        $script:state.baseline=New-ReviewedBaseline $script:state.latest
        $ui.BaselineStatus.Text='Reviewed comparison reference captured. Export explicitly to reuse in another session.'
        $ui.ExportBaselineButton.IsEnabled=$true
    }catch{Show-Problem 'Capture requires a successful uncapped process snapshot with recognized families.'}
})
$ui.ImportBaselineButton.Add_Click({
    if($script:state.job -or $script:state.monitor){Show-Problem 'Stop monitoring before importing a baseline.';return}
    $dialog=[Microsoft.Win32.OpenFileDialog]::new()
    $dialog.Filter='Reviewed JSON baseline (*.json)|*.json';$dialog.CheckFileExists=$true
    if($dialog.ShowDialog($window) -eq $true){
        try{
            $script:state.baseline=Import-ReviewedBaseline $dialog.FileName
            $ui.BaselineStatus.Text='Reviewed baseline loaded. Comparison applies to the next snapshot.'
            $ui.ExportBaselineButton.IsEnabled=$true
        }catch{Show-Problem 'The baseline could not be validated. No new reference was loaded.'}
    }
})
$ui.ExportBaselineButton.Add_Click({try{Save-Report $script:state.baseline 'shadow-ai-reviewed-baseline.json'}catch{Show-Problem 'Baseline export failed.'}})
$ui.ClearBaselineButton.Add_Click({
    if($script:state.job -or $script:state.monitor){Show-Problem 'Stop monitoring before clearing the baseline.';return}
    $script:state.baseline=$null;$ui.BaselineStatus.Text='No reviewed baseline active.';$ui.ExportBaselineButton.IsEnabled=$false
})
$ui.ClearHistoryButton.Add_Click({
    if($script:state.monitor -or $script:state.job){Show-Problem 'Stop monitoring before clearing saved summaries.';return}
    if([System.Windows.MessageBox]::Show($window,'Clear the saved summary rows on this device? This is not forensic erasure.','Shadow AI Detector',[System.Windows.MessageBoxButton]::YesNo,[System.Windows.MessageBoxImage]::Question) -ne [System.Windows.MessageBoxResult]::Yes){return}
    try{
        if(-not (Initialize-NativeSupport)){throw 'Native support unavailable'}
        [ShadowAI.HistoryStore]::Clear($historyPath)
        Set-Rows $ui.SavedHistoryGrid @()
        $ui.SavedHistoryStatus.Text='Saved summary rows cleared.'
    }catch{Show-Problem 'Saved summaries could not be cleared.'}
})
$ui.ExportButton.Add_Click({try{Save-Report $script:state.latest 'shadow-ai-endpoint.json'}catch{Show-Problem 'Export failed.'}})
$ui.ExportCodeButton.Add_Click({try{Save-Report $script:state.code 'shadow-ai-code.json'}catch{Show-Problem 'Export failed.'}})
$ui.BrowseButton.Add_Click({
    $dialog=[System.Windows.Forms.FolderBrowserDialog]::new()
    try{if($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){$ui.RepoPath.Text=$dialog.SelectedPath}}finally{$dialog.Dispose()}
})
$ui.ScanButton.Add_Click({
    try{
        $path=$ui.RepoPath.Text.Trim()
        if($path -notmatch '^[a-zA-Z]:\\' -or -not (Test-Path -LiteralPath $path -PathType Container)){throw 'Invalid local directory'}
        $node=(Get-Command node.exe -CommandType Application -ErrorAction Stop|Select-Object -First 1).Source
        $script:state.kind='code'
        $script:state.job=Start-Job -ScriptBlock {
            param($exe,$cli,$target)
            $ErrorActionPreference='Stop'
            $result=& $exe $cli scan $target --json
            if($LASTEXITCODE -notin @(0,2)){throw 'Repository scan failed'}
            $text=$result -join [Environment]::NewLine
            if($text.Length -gt 16777216){throw 'Report exceeds preview limit'}
            $text
        } -ArgumentList $node,(Join-Path $root 'src\cli.js'),$path
        $script:state.deadline=[datetime]::UtcNow.AddSeconds(120)
        $ui.CodeStatus.Text='Scanning repository...';Update-Controls
    }catch{Show-Problem 'Choose a local repository and ensure Node.js 22 or newer is installed.'}
})
$timer=[Windows.Threading.DispatcherTimer]::new()
$timer.Interval=[TimeSpan]::FromMilliseconds(500)
$timer.Add_Tick({
    if($script:state.job){
        $job=$script:state.job
        if($job.State -in @('Completed','Failed','Stopped')){
            $script:state.job=$null
            try{
                if($job.State -ne 'Completed'){throw 'Worker failed'}
                $raw=(Receive-Job -Job $job -ErrorAction Stop) -join [Environment]::NewLine
                if($raw.Length -gt 16777216){throw 'Report too large'}
                $report=$raw|ConvertFrom-Json -ErrorAction Stop
                if($script:state.kind -eq 'endpoint'){Render-Endpoint $report}else{Render-Code $report}
            }catch{
                $ui.StatusLabel.Text='Inspection failed. Previous successful results retained.'
                if($script:state.kind -eq 'code'){$ui.CodeStatus.Text='Scan failed or output exceeded preview limit.'}
                $script:state.monitor=$false
            }finally{Remove-Job -Job $job -Force -ErrorAction SilentlyContinue}
            if($script:state.monitor){$script:state.next=[datetime]::UtcNow.AddSeconds($script:state.options.interval)}
            Update-Controls
        }elseif([datetime]::UtcNow -gt $script:state.deadline){
            Stop-Collection;$ui.StatusLabel.Text='Inspection timed out; monitoring stopped.'
        }
    }elseif($script:state.monitor -and [datetime]::UtcNow -ge $script:state.next){
        try{Start-Inspection $script:state.options}catch{Stop-Collection;$ui.StatusLabel.Text='Monitoring stopped after worker startup error.'}
    }
})
$window.Add_Closing({$timer.Stop();Stop-Collection})
if($SmokeTest){
    # Exercise real WPF controls and renderer using synthetic data, no telemetry.
    $fixture=[pscustomobject]@{schemaVersion=1;type='shadow-ai-endpoint';collectedAt='2026-12-31T00:00:00Z';installedHints=@('Claude');applications=@([pscustomobject]@{app='Claude';processCount=1});assessment=@();processes=@([pscustomobject]@{app='Claude';executable='claude.exe';processId=42;identity='name-hint';fingerprint=$null;version=$null});events=@();connections=@();alerts=@();coverage=@([pscustomobject]@{source='Security';status='not-requested';count=0})}
    for($i=0;$i -lt 22;$i++){Render-Endpoint $fixture}
    if($ui.ProcessCount.Text -ne '1' -or $ui.CoverageGrid.ItemsSource.Count -ne 1 -or $ui.HistoryGrid.ItemsSource.Count -ne 20 -or -not $ui.ExportButton.IsEnabled){throw 'WPF endpoint rendering failed'}
    Render-Code ([pscustomobject]@{schemaVersion=1;coverage=[pscustomobject]@{complete=$false;files=1};findings=@([pscustomobject]@{id='npm:openai';path='app.js'})})
    if($ui.CodeStatus.Text -notlike 'INCOMPLETE*' -or $ui.CodeGrid.ItemsSource.Count -ne 1){throw 'WPF code rendering failed'}
    $ui.MinutesInput.Text='99'
    $rejected=$false;try{Read-Options|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw 'Invalid option accepted'}
    $ui.MinutesInput.Text='15'
    $window.Measure([Windows.Size]::new(1200,800));$window.Arrange([Windows.Rect]::new(0,0,1200,800));$window.UpdateLayout()
    # Run the actual foreground worker through the dispatcher, not just the
    # renderer. Explicitly select this test's own PowerShell executable.
    $ui.CustomProcess.Text=[IO.Path]::GetFileName((Get-Process -Id $PID).Path)
    $ui.EventsOption.IsChecked=$false;$ui.NetworkOption.IsChecked=$false
    $options=Read-Options
    $script:state.latest=$null
    Start-Inspection $options
    if(-not $ui.StopButton.IsEnabled -or $ui.StartButton.IsEnabled){throw 'Worker control state incorrect'}
    $timer.Start()
    $frame=[Windows.Threading.DispatcherFrame]::new()
    $probe=[Windows.Threading.DispatcherTimer]::new()
    $probe.Interval=[TimeSpan]::FromMilliseconds(200)
    $script:smokeDeadline=[datetime]::UtcNow.AddSeconds(90)
    $probe.Add_Tick({
        if($null -eq $script:state.job -or [datetime]::UtcNow -gt $script:smokeDeadline){$frame.Continue=$false}
    })
    $probe.Start()
    [Windows.Threading.Dispatcher]::PushFrame($frame)
    $probe.Stop()
    if($null -ne $script:state.job -or $null -eq $script:state.latest){$timer.Stop();Stop-Collection;throw 'Actual desktop worker did not render a snapshot'}
    if(-not @($script:state.latest.processes|Where-Object{$_.processId -eq $PID}).Count){throw 'Desktop worker did not find selected current process'}
    $script:state.monitor=$true;$script:state.options=$options
    Start-Inspection $options
    Stop-Collection
    if($script:state.monitor -or $null -ne $script:state.job -or $ui.StopButton.IsEnabled){throw 'Stop did not clear monitoring state'}
    $timer.Stop()
    $window.Close()
    Write-Output 'Actual WPF worker and stop controls passed.'
    Write-Output 'Native WPF desktop smoke passed: XAML, evidence rendering, history cap, incomplete scan, settings validation.'
    return
}
$timer.Start()
[void]$window.ShowDialog()
