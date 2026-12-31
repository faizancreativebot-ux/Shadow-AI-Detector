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
if(args.SequenceEqual(new[]{"--etw-fixture"}))
{
    if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")throw new Exception("Hosted CI only");
    Check(TraceWindow.IsAuthorizedContext(),"Authorized hosted ETW context unavailable");
    using var self=Process.GetCurrentProcess();
    var fixture=Path.Combine(Path.GetTempPath(),"shadow-etw-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(fixture);
    using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(45));
    var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var capture=Task.Run(()=>TraceWindow.Collect(new Options(Network:true,ExactProcess:self.ProcessName+".exe",ProtectedFolder:fixture,Descendants:true),TimeSpan.FromSeconds(15),deadline.Token,()=>ready.TrySetResult()));
    try{
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(15));
        await Task.Delay(1000);
        var bytes=new byte[32768];System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        var path=Path.Combine(fixture,"synthetic.bin");await File.WriteAllBytesAsync(path,bytes,deadline.Token);
        Check((await File.ReadAllBytesAsync(path,deadline.Token)).SequenceEqual(bytes),"Fixture read");
        using var server=new TcpListener(IPAddress.Loopback,0);server.Start();
        using var sender=new TcpClient();await sender.ConnectAsync(IPAddress.Loopback,((IPEndPoint)server.LocalEndpoint).Port,deadline.Token);
        using var receiver=await server.AcceptTcpClientAsync(deadline.Token);
        await sender.GetStream().WriteAsync(bytes,deadline.Token);
        var actual=new byte[bytes.Length];await receiver.GetStream().ReadExactlyAsync(actual,deadline.Token);
        Check(actual.SequenceEqual(bytes),"Receiver ground truth");
        using var udpReceiver=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));using var udpSender=new UdpClient();
        await udpSender.SendAsync(bytes.AsMemory(0,512),(IPEndPoint)udpReceiver.Client.LocalEndPoint!,deadline.Token);
        Check((await udpReceiver.ReceiveAsync(deadline.Token)).Buffer.Length==512,"UDP receiver ground truth");
        using var server6=new TcpListener(IPAddress.IPv6Loopback,0);server6.Start();
        using var sender6=new TcpClient(AddressFamily.InterNetworkV6);await sender6.ConnectAsync(IPAddress.IPv6Loopback,((IPEndPoint)server6.LocalEndpoint).Port,deadline.Token);
        using var receiver6=await server6.AcceptTcpClientAsync(deadline.Token);
        await sender6.GetStream().WriteAsync(bytes,deadline.Token);
        var actual6=new byte[bytes.Length];await receiver6.GetStream().ReadExactlyAsync(actual6,deadline.Token);
        Check(actual6.SequenceEqual(bytes),"IPv6 receiver ground truth");
        using var udpReceiver6=new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback,0));using var udpSender6=new UdpClient(AddressFamily.InterNetworkV6);
        await udpSender6.SendAsync(bytes.AsMemory(0,512),(IPEndPoint)udpReceiver6.Client.LocalEndPoint!,deadline.Token);
        Check((await udpReceiver6.ReceiveAsync(deadline.Token)).Buffer.Length==512,"IPv6 UDP receiver ground truth");
        using var child=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"ping.exe"),"-n 5 127.0.0.1"){UseShellExecute=false,CreateNoWindow=true})??throw new Exception("Fixture child");
        var report=await capture.WaitAsync(deadline.Token);
        Check(report.Coverage.Single(x=>x.Source=="advanced-etw").Status=="bounded-window-complete","ETW coverage degraded: "+JsonSerializer.Serialize(report.Coverage));
        Check(report.Traffic.Any(x=>x.ProcessId==Environment.ProcessId&&x.Protocol=="tcp4"&&x.AddressCategory=="loopback"&&x.ObservedSendBytes>=bytes.Length),"TCP bytes missing");
        Check(report.Traffic.Any(x=>x.ProcessId==Environment.ProcessId&&x.Protocol=="udp4"&&x.AddressCategory=="loopback"&&x.ObservedSendBytes>=512),"UDP bytes missing");
        Check(report.Traffic.Any(x=>x.ProcessId==Environment.ProcessId&&x.Protocol=="tcp6"&&x.AddressCategory=="loopback"&&x.ObservedSendBytes>=bytes.Length),"IPv6 TCP bytes missing");
        Check(report.Traffic.Any(x=>x.ProcessId==Environment.ProcessId&&x.Protocol=="udp6"&&x.AddressCategory=="loopback"&&x.ObservedSendBytes>=512),"IPv6 UDP bytes missing");
        Check(report.Traffic.Any(x=>x.ProcessId==Environment.ProcessId&&x.Protocol=="tcp4"&&x.StartObserved),"TCP lifecycle start missing");
        foreach(string protocol in new[]{"tcp4","tcp6","udp4","udp6"}){
            long expected=protocol.StartsWith("tcp")?bytes.Length:512;
            var observed=report.Traffic.Where(x=>x.ProcessId==Environment.ProcessId&&x.Protocol==protocol&&x.AddressCategory=="loopback").Sum(x=>x.ObservedSendBytes);
            Console.WriteLine("SHADOW_AI_ETW_ACCOUNTING "+JsonSerializer.Serialize(new{protocol,expectedReceiverBytes=expected,observedSendEventBytes=observed,delta=observed-expected}));
        }
        Check(report.Events.Any(x=>x.ProcessId==Environment.ProcessId&&x.Signal=="file-read-request-observed"&&x.Category=="custom-folder"),"File request missing");
        Check(!JsonSerializer.Serialize(report).Contains("synthetic.bin")&&!JsonSerializer.Serialize(report).Contains("127.0.0.1"),"Raw metadata leaked");
        Check(Exposure.Evaluate(report,ExposurePolicy.Default).Investigations.All(x=>x.State!="suspected-exposure"),"Actual loopback falsely classified as exposure");
        Console.WriteLine("SHADOW_AI_ETW_COMPLETION "+JsonSerializer.Serialize(report.Coverage.Single(x=>x.Source=="etw-file-completion-correlation")));
        Console.WriteLine("Actual authorized ETW fixture: file request, TCP and UDP outbound event sizes, controlled receiver ground truth and redaction passed.");
    }finally{deadline.Cancel();try{await capture;}catch{}Directory.Delete(fixture,true);}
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
    var t=DateTimeOffset.UtcNow;
    var completedRead=new Observation("Claude",me.ProcessId,me.Instance,t.AddSeconds(1),"ETW","file-read-completed-observed","documents",ObservedBytes:8192);
    var bucket=new TransferBucket("Claude",me.ProcessId,me.Instance,"tcp4","non-private-address","synthetic-token",443,t.AddSeconds(2),t.AddSeconds(3),8192,0);
    var tr=new TraceReport(1,t,t.AddSeconds(10),[completedRead],[],[new SourceHealth("advanced-etw","bounded-window-complete",1)],Buckets:[bucket]);
    var verdict=Exposure.Evaluate(tr,ExposurePolicy.Default);
    Check(verdict.Investigations.Single().State=="suspected-exposure"&&verdict.Investigations.Single().Disclosure=="not-established","Exposure classification");
    Check(Exposure.Evaluate(tr with{Buckets=[bucket with{Instance="reused"}]},ExposurePolicy.Default).Investigations.All(x=>x.State!="suspected-exposure"),"Cross-process false exposure");
    Check(Exposure.Evaluate(tr with{Buckets=[bucket with{FirstSeen=t,LastSeen=t.AddSeconds(3)}]},ExposurePolicy.Default).Investigations.All(x=>x.State!="suspected-exposure"),"Pre-access traffic false exposure");
    Check(Exposure.Evaluate(tr with{Buckets=[bucket with{AddressCategory="loopback"}]},ExposurePolicy.Default).Investigations.All(x=>x.State!="suspected-exposure"),"Loopback false exposure");
    Check(Exposure.Evaluate(tr with{Events=[completedRead with{Signal="file-read-request-observed"}]},ExposurePolicy.Default).Investigations.All(x=>x.State!="suspected-exposure"),"Request misclassified as completed");
    Check(Exposure.Evaluate(tr with{Coverage=[new SourceHealth("advanced-etw","partial",1)]},ExposurePolicy.Default).Investigations.Single().Confidence=="limited","Coverage loss ignored");
    Check(Exposure.Evaluate(tr,ExposurePolicy.Default with{MinimumObservedSendBytes=8193}).Investigations.All(x=>x.State!="suspected-exposure"),"Review threshold ignored");
    bool invalidPolicy=false;try{Exposure.Validate(ExposurePolicy.Default with{CorrelationSeconds=0});}catch(ArgumentException){invalidPolicy=true;}
    Check(invalidPolicy,"Invalid policy accepted");
    var multi=Enumerable.Range(0,2000).Select(i=>completedRead with{Time=t.AddMilliseconds(i)}).ToArray();
    var watch=Stopwatch.StartNew();
    var measured=Exposure.Evaluate(tr with{Events=multi,Buckets=Enumerable.Repeat(bucket,2000).ToArray()},ExposurePolicy.Default);
    watch.Stop();Check(measured.Investigations.Single().State=="suspected-exposure","Bounded synthetic correlation stress");
    Console.WriteLine("SHADOW_AI_RULE_BENCHMARK "+JsonSerializer.Serialize(new{reads=multi.Length,buckets=2000,elapsedMilliseconds=watch.Elapsed.TotalMilliseconds,scope="synthetic-rule-only"}));
    Console.WriteLine("Evidence-based exposure rules: temporal, identity, loopback, request-only and missing-coverage negative controls passed.");
    Console.WriteLine("Compiled collector: actual current-user process, loopback TCP, IPv6 parsing, redaction, cancellation, and correlation passed.");
}
finally{listener.Stop();}
