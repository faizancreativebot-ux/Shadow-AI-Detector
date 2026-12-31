using ShadowAI.Core;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Text.Json;
using Microsoft.Win32;
using System.IO;
namespace ShadowAI.Desktop;
public static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        var app=new Application();
        var window=new MainWindow();
        if(args.SequenceEqual(new[]{"--smoke"})){window.Close();return;}
        app.Run(window);
    }
}
internal sealed class MainWindow:Window
{
    readonly Collector collector=new();
    readonly CheckBox network=new(){Content="TCP snapshots",Margin=new Thickness(8)};
    readonly CheckBox events=new(){Content="Existing audit records",Margin=new Thickness(8)};
    readonly CheckBox descendants=new(){Content="Include child process hints",Margin=new Thickness(8)};
    readonly Button exportTrace=new(){Content="Export trace and investigations",Margin=new Thickness(8)};
    readonly Button trace=new(){Content="Authorized ETW (30 seconds)",Margin=new Thickness(8)};
    readonly DataGrid traceEvents=Grid(),traceTraffic=Grid(),traceHealth=Grid(),investigations=Grid();
    InvestigationResult? latestInvestigations;
    TraceReport? latestTrace;
    readonly Button scan=new(){Content="Select trusted Node and scan folder",Margin=new Thickness(8)};
    readonly Button scanExport=new(){Content="Export scan JSON",Margin=new Thickness(8),IsEnabled=false};
    readonly TextBox scanReport=new(){IsReadOnly=true,AcceptsReturn=true,TextWrapping=TextWrapping.NoWrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Auto,Margin=new Thickness(10)};
    RepositoryResult? repositoryResult;
    readonly CheckBox persist=new(){Content="Save summary counts locally",Margin=new Thickness(8)};
    readonly Button capture=new(){Content="Capture reviewed baseline",Margin=new Thickness(8)};
    readonly Button import=new(){Content="Import baseline",Margin=new Thickness(8)};
    readonly Button saveBaseline=new(){Content="Export baseline",Margin=new Thickness(8)};
    readonly Button clearBaseline=new(){Content="Clear baseline",Margin=new Thickness(8)};
    readonly Button clearHistory=new(){Content="Clear saved summaries",Margin=new Thickness(8)};
    readonly DataGrid history=Grid(),changes=Grid(),networkHistory=Grid(),installed=Grid();
    readonly SessionHistory sessionHistory=new();
    readonly string historyPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ShadowAI Detector","compiled-history.sqlite");
    ReviewedBaseline? baseline;
    readonly Button monitor=new(){Content="Start monitoring",Margin=new Thickness(8)};
    readonly TextBox folder=new(){Width=170,Margin=new Thickness(8),ToolTip="Optional protected folder (absolute local path)"};
    readonly CheckBox hash=new(){Content="Executable hashes",Margin=new Thickness(8)};
    readonly TextBox name=new(){Width=160,Margin=new Thickness(8),ToolTip="Optional exact executable basename"};
    readonly TextBlock status=new(){Text="Idle. Collection is explicit.",Margin=new Thickness(12),TextWrapping=TextWrapping.Wrap};
    readonly Button start=new(){Content="Inspect",Margin=new Thickness(8),Padding=new Thickness(12,5,12,5)};
    readonly Button stop=new(){Content="Stop",Margin=new Thickness(8),IsEnabled=false};
    readonly Button export=new(){Content="Export JSON",Margin=new Thickness(8),IsEnabled=false};
    readonly DataGrid groups=Grid(),processes=Grid(),connections=Grid(),activity=Grid(),reviews=Grid(),coverage=Grid();
    Snapshot? latest;
    CancellationTokenSource? pending;
    static DataGrid Grid()=>new(){IsReadOnly=true,AutoGenerateColumns=true,CanUserAddRows=false,CanUserDeleteRows=false,Margin=new Thickness(10)};
    internal MainWindow()
    {
        Title="Shadow AI Detector | compiled foundation preview";
        Width=1100;Height=720;MinWidth=750;MinHeight=450;
        var root=new DockPanel();
        var top=new StackPanel();
        top.Children.Add(new TextBlock{Text="Shadow AI Detector  /  v0.9.1",FontSize=25,FontWeight=FontWeights.SemiBold,Margin=new Thickness(14)});
        top.Children.Add(new TextBlock{Text="Local, current user observations. Missing evidence does not establish safety.",Margin=new Thickness(14,0,14,8)});
        var toolbar=new WrapPanel();
        foreach(var item in new UIElement[]{network,events,hash,descendants,persist,name,folder,start,monitor,trace,stop,export,exportTrace})toolbar.Children.Add(item);
        top.Children.Add(toolbar);top.Children.Add(status);
        DockPanel.SetDock(top,Dock.Top);root.Children.Add(top);
        var tabs=new TabControl();
        foreach(var (label,grid) in new[]{("Exposure investigations",investigations),("Advanced activity",traceEvents),("Observed ETW bytes",traceTraffic),("Trace coverage",traceHealth),("Installed hints",installed),("Observed connections",networkHistory),("Applications",groups),("Processes",processes),("Network",connections),("Activity",activity),("Assessment",reviews),("Coverage",coverage)})
            tabs.Items.Add(new TabItem{Header=label,Content=grid});
        var reviewPanel=new DockPanel();var reviewButtons=new WrapPanel();
        foreach(var button in new[]{capture,import,saveBaseline,clearBaseline})reviewButtons.Children.Add(button);
        DockPanel.SetDock(reviewButtons,Dock.Top);reviewPanel.Children.Add(reviewButtons);reviewPanel.Children.Add(changes);
        tabs.Items.Add(new TabItem{Header="Reviewed baseline",Content=reviewPanel});
        var historyPanel=new DockPanel();
        var historyControls=new StackPanel();
        historyControls.Children.Add(new TextBlock{Text="Optional local aggregate counts only. 200 rows / 30 days on writes. Not encrypted.",Margin=new Thickness(10)});
        historyControls.Children.Add(clearHistory);
        DockPanel.SetDock(historyControls,Dock.Top);historyPanel.Children.Add(historyControls);historyPanel.Children.Add(history);
        tabs.Items.Add(new TabItem{Header="Saved summaries",Content=historyPanel});
        var codePanel=new DockPanel();
        var codeControls=new StackPanel();
        codeControls.Children.Add(new TextBlock{Text="Static repository scan. Select a trusted installed Node.js executable. Target code is not executed.",Margin=new Thickness(10)});
        var codeButtons=new WrapPanel();codeButtons.Children.Add(scan);codeButtons.Children.Add(scanExport);codeControls.Children.Add(codeButtons);
        DockPanel.SetDock(codeControls,Dock.Top);codePanel.Children.Add(codeControls);codePanel.Children.Add(scanReport);
        tabs.Items.Add(new TabItem{Header="Code scanner",Content=codePanel});
        root.Children.Add(tabs);Content=root;
        exportTrace.Click+=(_,_)=>{
            if(latestTrace==null||latestInvestigations==null)return;
            var dialog=new SaveFileDialog{Filter="JSON (*.json)|*.json",FileName="shadow-ai-trace-review.json",OverwritePrompt=true};
            if(dialog.ShowDialog(this)==true)try{File.WriteAllText(dialog.FileName,JsonSerializer.Serialize(new{Trace=latestTrace,Investigations=latestInvestigations}));status.Text="Trace metadata exported; review before sharing.";}catch{status.Text="Trace export failed.";}
        };
        trace.Click+=async (_,_)=>{
            if(pending!=null)return;
            if(!TraceWindow.IsAuthorizedContext()){status.Text="Advanced tracing unavailable in this context. No automatic elevation.";return;}
            if(MessageBox.Show(this,"Start a 30 second system trace in an authorized environment? Only selected current-user app metadata is retained; Windows trace providers can expose sensitive system activity. No payloads or trace files are saved.","Authorized collection",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
            using var cts=new CancellationTokenSource();pending=cts;
            start.IsEnabled=false;monitor.IsEnabled=false;scan.IsEnabled=false;trace.IsEnabled=false;stop.IsEnabled=true;
            var options=new Options(Network:true,Events:true,ExactProcess:string.IsNullOrWhiteSpace(name.Text)?null:name.Text.Trim(),ProtectedFolder:string.IsNullOrWhiteSpace(folder.Text)?null:folder.Text.Trim(),Descendants:descendants.IsChecked==true);
            status.Text="Authorized bounded ETW collection in progress...";
            try{
                var report=await Task.Run(()=>TraceWindow.Collect(options,TimeSpan.FromSeconds(30),cts.Token));
                latestTrace=report;latestInvestigations=Exposure.Evaluate(report,ExposurePolicy.Default);
                investigations.ItemsSource=latestInvestigations.Investigations.Select(x=>new{x.App,x.ProcessId,x.Rule,x.Severity,x.Confidence,x.State,x.Explanation,x.RecommendedAction,x.Disclosure}).ToArray();
                traceEvents.ItemsSource=report.Events;traceTraffic.ItemsSource=report.Traffic;traceHealth.ItemsSource=report.Coverage;
                status.Text="Trace ended. Observed event sizes are not exact application payload or delivery evidence. Review trace coverage.";
            }catch(OperationCanceledException){status.Text="Trace stopped.";}
            catch{status.Text="Trace unavailable or failed; no security settings were changed.";}
            finally{pending=null;start.IsEnabled=true;monitor.IsEnabled=true;scan.IsEnabled=true;trace.IsEnabled=true;stop.IsEnabled=false;}
        };
        scan.Click+=async (_,_)=>{
            if(pending!=null)return;
            var node=new OpenFileDialog{Filter="Node.js executable (node.exe)|node.exe",CheckFileExists=true};
            if(node.ShowDialog(this)!=true)return;
            var target=new OpenFolderDialog{Title="Select authorized local repository"};
            if(target.ShowDialog(this)!=true)return;
            using var cts=new CancellationTokenSource();pending=cts;
            start.IsEnabled=false;monitor.IsEnabled=false;scan.IsEnabled=false;stop.IsEnabled=true;
            status.Text="Scanning local repository...";
            try{
                var result=await RepositoryScan.Run(node.FileName,Path.Combine(AppContext.BaseDirectory,"scanner","src","cli.js"),target.FolderName,cts.Token);
                repositoryResult=result;
                scanReport.Text=result.Json.Length<=1024*1024?result.Json:result.Json[..(1024*1024)]+"\n[Display capped. Full bounded report available via export.]";
                scanExport.IsEnabled=true;
                status.Text=result.ExitCode==0?"Repository scan completed. Observations are not a safety verdict.":"Repository scan incomplete. Review coverage.";
            }catch(OperationCanceledException){status.Text="Repository scan stopped.";}
            catch{status.Text="Repository scan failed; verify trusted Node and local paths.";}
            finally{pending=null;start.IsEnabled=true;monitor.IsEnabled=true;scan.IsEnabled=true;stop.IsEnabled=false;}
        };
        scanExport.Click+=(_,_)=>{
            if(repositoryResult==null)return;
            var dialog=new SaveFileDialog{Filter="JSON (*.json)|*.json",FileName="shadow-ai-code-report.json",OverwritePrompt=true};
            if(dialog.ShowDialog(this)==true)try{File.WriteAllText(dialog.FileName,repositoryResult.Json);status.Text="Code report exported.";}catch{status.Text="Code report export failed.";}
        };
        capture.Click+=(_,_)=>{
            if(pending!=null||latest==null)return;
            if(MessageBox.Show(this,"Use this observed sample as a reviewed reference? It does not establish safety.","Reviewed baseline",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
            try{baseline=Baseline.Capture(latest);changes.ItemsSource=Array.Empty<Change>();status.Text="Reviewed reference captured.";}
            catch{status.Text="Baseline requires complete process sample and recognized families.";}
        };
        import.Click+=(_,_)=>{
            if(pending!=null)return;
            var dialog=new OpenFileDialog{Filter="JSON (*.json)|*.json"};
            if(dialog.ShowDialog(this)==true)try{baseline=Baseline.Import(dialog.FileName);status.Text="Reviewed reference loaded; compare next inspection.";}catch{status.Text="Invalid baseline; existing reference retained.";}
        };
        saveBaseline.Click+=(_,_)=>{
            if(baseline==null||pending!=null)return;
            var dialog=new SaveFileDialog{Filter="JSON (*.json)|*.json",FileName="shadow-ai-reviewed-baseline.json",OverwritePrompt=true};
            if(dialog.ShowDialog(this)==true)try{File.WriteAllText(dialog.FileName,JsonSerializer.Serialize(baseline));status.Text="Baseline exported.";}catch{status.Text="Baseline export failed.";}
        };
        clearBaseline.Click+=(_,_)=>{if(pending==null){baseline=null;changes.ItemsSource=Array.Empty<Change>();}};
        clearHistory.Click+=async (_,_)=>{
            if(pending!=null)return;
            if(MessageBox.Show(this,"Clear saved summary rows? This is not forensic erasure.","Saved summaries",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
            clearHistory.IsEnabled=false;start.IsEnabled=false;monitor.IsEnabled=false;
            try{await Task.Run(()=>ShadowAI.HistoryStore.Clear(historyPath));history.ItemsSource=null;status.Text="Saved summary rows cleared.";}
            catch{status.Text="Saved summary clear failed.";}
            finally{clearHistory.IsEnabled=true;start.IsEnabled=true;monitor.IsEnabled=true;}
        };
        start.Click+=async (_,_)=>await Inspect(false);
        monitor.Click+=async (_,_)=>await Inspect(true);
        stop.Click+=(_,_)=>pending?.Cancel();
        export.Click+=(_,_)=>{
            if(latest==null)return;
            var dialog=new SaveFileDialog{Filter="JSON (*.json)|*.json",FileName="shadow-ai-snapshot.json",OverwritePrompt=true};
            if(dialog.ShowDialog(this)==true)
            {
                try{File.WriteAllText(dialog.FileName,JsonSerializer.Serialize(latest,new JsonSerializerOptions{WriteIndented=true}));status.Text="Exported. Review metadata before sharing.";}
                catch{status.Text="Export failed.";}
            }
        };
        Closing+=(_,_)=>pending?.Cancel();
    }
    async Task Inspect(bool repeat)
    {
        if(pending!=null)return;
        using var cts=new CancellationTokenSource();pending=cts;
        start.IsEnabled=false;monitor.IsEnabled=false;scan.IsEnabled=false;stop.IsEnabled=true;status.Text="Inspecting selected sources...";
        var options=new Options(network.IsChecked==true,events.IsChecked==true,hash.IsChecked==true,string.IsNullOrWhiteSpace(name.Text)?null:name.Text.Trim(),string.IsNullOrWhiteSpace(folder.Text)?null:folder.Text.Trim(),descendants.IsChecked==true);
        bool save=persist.IsChecked==true;
        try
        {
            do {
            using var sample=CancellationTokenSource.CreateLinkedTokenSource(cts.Token);sample.CancelAfter(TimeSpan.FromSeconds(120));
            var previous=latest;
            latest=await Task.Run(()=>collector.Inspect(options,sample.Token),sample.Token);
            installed.ItemsSource=latest.Installed;
            networkHistory.ItemsSource=sessionHistory.Update(latest);
            changes.ItemsSource=SessionHistory.NetworkChanges(previous,latest);
            groups.ItemsSource=Collector.Group(latest);
            processes.ItemsSource=latest.Processes;connections.ItemsSource=latest.Connections;activity.ItemsSource=latest.Events;reviews.ItemsSource=latest.Assessments;coverage.ItemsSource=latest.Coverage;
            status.Text=$"{latest.Processes.Length} process observations | {latest.Connections.Length} TCP rows | {latest.Events.Length} activity records. Check coverage.";export.IsEnabled=true;
            if(baseline!=null)try{changes.ItemsSource=SessionHistory.NetworkChanges(previous,latest).Concat(Baseline.Compare(baseline,latest)).ToArray();}catch{changes.ItemsSource=null;status.Text+=" Baseline comparison unavailable.";}
            if(save){
                var report=latest;
                try{history.ItemsSource=await Task.Run(()=>ShadowAI.HistoryStore.Add(historyPath,report.CapturedAt.ToUnixTimeSeconds(),Collector.Group(report).Length,report.Processes.Length,report.Events.Length,report.Connections.Length,report.Assessments.Count(x=>x.State.StartsWith("review-",StringComparison.Ordinal))));}
                catch{status.Text+=" Summary storage unavailable.";}
            }
            if(repeat)await Task.Delay(TimeSpan.FromSeconds(30),cts.Token);
            }while(repeat&&!cts.IsCancellationRequested);
        }
        catch(OperationCanceledException){status.Text="Collection stopped or timed out. Previous snapshot retained.";}
        catch{status.Text="Inspection failed. Review authorized permissions and input.";}
        finally{pending=null;start.IsEnabled=true;monitor.IsEnabled=true;scan.IsEnabled=true;stop.IsEnabled=false;}
    }
}
