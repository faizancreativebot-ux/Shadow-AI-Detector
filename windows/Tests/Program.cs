using ShadowAI.Core;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using System.Text.Json;
using System.Buffers.Binary;
static void Check(bool condition,string message){if(!condition)throw new Exception(message);}
Check(Collector.Category(IPAddress.Parse("127.0.0.1"))=="loopback","loopback");
Check(Collector.Category(IPAddress.Parse("10.1.2.3"))=="local-or-private","private");
Check(Collector.Category(IPAddress.Parse("::ffff:192.168.1.2"))=="local-or-private","mapped private");
Check(Collector.Category(IPAddress.Parse("2606:4700::1"))=="non-private-address","IPv6 category");
byte[] v6=new byte[60];
BinaryPrimitives.WriteInt32LittleEndian(v6,1);
IPAddress.IPv6Loopback.GetAddressBytes().CopyTo(v6,28);
BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(48),443);
BinaryPrimitives.WriteInt32LittleEndian(v6.AsSpan(52),5);
BinaryPrimitives.WriteInt32LittleEndian(v6.AsSpan(56),42);
Check(Native.ParseTcp(v6,23).Single().Port==443&&Native.ParseTcp(v6,23).Single().Pid==42,"IPv6 row offsets");
if(args.Length==2&&args[0]=="--audit-fixture")
{
    if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")throw new Exception("Hosted CI only");
    string path=Path.GetFullPath(args[1]);
    Check(File.ReadAllText(path)=="synthetic fixture only","Fixture content");
    using var current=Process.GetCurrentProcess();
    var engine=new Collector();
    Snapshot? captured=null;
    for(int attempt=0;attempt<3;attempt++){
        captured=engine.Inspect(new Options(Events:true,ExactProcess:current.ProcessName+".exe",ProtectedFolder:Path.GetDirectoryName(path)));
        if(captured.Events.Any(e=>e.ProcessId==Environment.ProcessId&&e.Signal=="audited-file-read-or-list"&&e.Category=="custom-folder"))break;
        await Task.Delay(1000);
    }
    Check(captured!=null&&captured.Events.Any(e=>e.ProcessId==Environment.ProcessId&&e.Signal=="audited-file-read-or-list"&&e.Category=="custom-folder"),"Actual compiled audited read missing");
    Check(captured!.Assessments.Any(e=>e.State=="review-observed-access"||e.State=="review-correlation"),"Audit review missing");
    Check(!JsonSerializer.Serialize(captured).Contains("synthetic.txt"),"Fixture path leaked");
    Console.WriteLine("Compiled collector actual Windows 4663 audited synthetic file read and privacy review passed.");
    return;
}
if(args.Length==3&&args[0]=="--scanner-fixture")
{
    var fixture=Path.Combine(Path.GetTempPath(),"shadow-compiled-scanner-"+Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(fixture);
    try{
        File.WriteAllText(Path.Combine(fixture,"package.json"),"{\"dependencies\":{\"openai\":\"1.0.0\"}}");
        var report=await RepositoryScan.Run(args[1],args[2],fixture);
        Check(report.ExitCode==0&&report.Json.Contains("openai",StringComparison.OrdinalIgnoreCase),"Bundled scanner detection missing");
        Console.WriteLine("Compiled repository bridge actual static scanner fixture passed.");
    }finally{Directory.Delete(fixture,true);}
    return;
}
var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
using var client=new TcpClient();
int port=((IPEndPoint)listener.LocalEndpoint).Port;
await client.ConnectAsync(IPAddress.Loopback,port);
using var peer=await listener.AcceptTcpClientAsync();
try
{
    using var current=Process.GetCurrentProcess();
    string name=current.ProcessName+".exe";
    var collector=new Collector();
    using var child=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"ping.exe"),"-n 20 127.0.0.1"){UseShellExecute=false,CreateNoWindow=true})??throw new Exception("Fixture child failed");
    Snapshot snapshot;
    try{
        snapshot=collector.Inspect(new Options(Network:true,ExactProcess:name,Descendants:true));
        Check(snapshot.Processes.Any(x=>x.ProcessId==child.Id&&x.ParentProcessId==Environment.ProcessId&&x.LineageDepth==1),"Actual child lineage missing");
        Check(Collector.Group(snapshot).Any(x=>x.App=="User selected application"&&x.Processes>=2),"Grouped inventory missing");
    }finally{if(!child.HasExited){child.Kill();child.WaitForExit(5000);}}
    var me=snapshot.Processes.Single(x=>x.ProcessId==Environment.ProcessId);
    Check(snapshot.Connections.Any(x=>x.ProcessId==me.ProcessId&&x.RemotePort==port&&x.AddressCategory=="loopback"),"Actual TCP observation missing");
    Check(snapshot.Connections.All(x=>x.BytesSent==null&&x.BytesReceived==null),"Unknown byte counters must remain null");
    Check(!JsonSerializer.Serialize(snapshot).Contains("127.0.0.1"),"Raw remote address leaked");
    Check(snapshot.Assessments.All(x=>x.Disclosure=="not-established"),"Unsupported disclosure verdict");
    using var cancel=new CancellationTokenSource();cancel.Cancel();
    bool stopped=false;try{collector.Inspect(new Options(),cancel.Token);}catch(OperationCanceledException){stopped=true;}
    Check(stopped,"Cancellation ignored");
    var now=DateTimeOffset.UtcNow;
    var read=new Observation(me.App,me.ProcessId,me.Instance,now,"Security","audited-file-read-or-list","documents");
    var outbound=new Observation(me.App,me.ProcessId,me.Instance,now.AddSeconds(1),"Sysmon","outbound-connection-observed","non-private-address");
    Check(Collector.Assess(new[]{me},new[]{read,outbound}).Single().State=="review-correlation","Correlation missed");
    Check(Collector.Assess(new[]{me},new[]{read,outbound with {Instance="reused"}}).Single().State=="review-observed-access","PID reuse false correlation");
    Check(Collector.Service("api.anthropic.com.")=="Anthropic"&&Collector.Service("anthropic.com.example.org")==null,"Service hostname matching");
    var flow=snapshot.Connections.First(x=>x.ProcessId==me.ProcessId&&x.RemotePort==port);
    var hint=outbound with{DestinationToken=flow.DestinationToken,RemotePort=flow.RemotePort,ServiceHint="Anthropic"};
    Check(Collector.CorrelatedService(flow,[hint])=="Anthropic","Service event attribution");
    Check(Collector.CorrelatedService(flow,[hint with{Instance="reused"}])==null,"Unrelated service attributed");
    var historyTracker=new SessionHistory();
    var first=historyTracker.Update(snapshot);
    Check(first.Length>0,"Flow history missing");
    Check(historyTracker.Update(snapshot).All(x=>x.Observations==2),"Flow history duplicate sample tracking");
    Check(Inventory.Family("ChatGPT Desktop")=="ChatGPT"&&Inventory.Family("fake ChatGPT")==null,"Inventory hint classification");
    var fixture=Path.Combine(Path.GetTempPath(),"shadow-compiled-history-"+Guid.NewGuid().ToString("N"));
    var db=Path.Combine(fixture,"history.sqlite");
    try{
        Check(ShadowAI.HistoryStore.Read(db).Length==0&&!Directory.Exists(fixture),"Read created storage");
        Check(ShadowAI.HistoryStore.Add(db,DateTimeOffset.UtcNow.ToUnixTimeSeconds(),1,2,3,4,1).Single().events==3,"SQLite write");
        Check(ShadowAI.HistoryStore.Read(db).Length==1,"SQLite reopen");
        ShadowAI.HistoryStore.Clear(db);Check(ShadowAI.HistoryStore.Read(db).Length==0,"SQLite clear");
        var clean=snapshot with{Processes=[me with{App="Claude",Fingerprint=new string('a',64)}],Coverage=[new SourceHealth("processes","snapshot-only",1)],Events=[]};
        var baseline=Baseline.Capture(clean);
        var path=Path.Combine(fixture,"baseline.json");File.WriteAllText(path,JsonSerializer.Serialize(baseline));
        var loaded=Baseline.Import(path);
        Check(Baseline.Compare(loaded,clean).Length==0,"Identical baseline changed");
        Check(Baseline.Compare(loaded,clean with{Processes=[clean.Processes[0] with{Fingerprint=new string('b',64)}]}).Single().Signal=="new-file-hash","Baseline drift missing");
        Check(Baseline.Capture(clean with{Events=[read with{App="Claude",Category="custom-folder"}]}).Families[0].Events.Length==0,"Custom folder label persisted");
        Console.WriteLine("Compiled SQLite summary and reviewed baseline tests passed.");
    }finally{if(Directory.Exists(fixture))Directory.Delete(fixture,true);}
    Console.WriteLine("Compiled collector: actual current-user process, loopback TCP, IPv6 parsing, redaction, cancellation, and correlation passed.");
}
finally{listener.Stop();}
