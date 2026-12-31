using System.Net;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
namespace ShadowAI.Core;
public sealed record TraceTraffic(string App,int ProcessId,string Instance,string Protocol,string AddressCategory,string DestinationToken,int RemotePort,long ObservedSendBytes,long ObservedReceiveBytes,int SendEvents,int ReceiveEvents,DateTimeOffset FirstSeen,DateTimeOffset LastSeen,string FlowToken,bool StartObserved=false,bool EndObserved=false);
public sealed record TransferBucket(string App,int ProcessId,string Instance,string Protocol,string AddressCategory,string DestinationToken,int RemotePort,DateTimeOffset FirstSeen,DateTimeOffset LastSeen,long SendBytes,long ReceiveBytes);
public sealed record TraceReport(int SchemaVersion,DateTimeOffset Started,DateTimeOffset Ended,Observation[] Events,TraceTraffic[] Traffic,SourceHealth[] Coverage,string Accounting="ETW reported event sizes; not application payload bytes, delivery confirmation or complete flow totals",TransferBucket[]? Buckets=null);
public static class TraceWindow
{
    public static bool IsAuthorizedContext()
    {
        using var identity=WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
    // Only a unique foreground session owned by this invocation is created.
    // No stack collection, trace file, automatic elevation or other-session changes.
    public static TraceReport Collect(Options options,TimeSpan duration,CancellationToken cancellation=default,Action? ready=null)
    {
        if(duration<TimeSpan.FromSeconds(1)||duration>TimeSpan.FromSeconds(60))throw new ArgumentOutOfRangeException(nameof(duration));
        cancellation.ThrowIfCancellationRequested();
        if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,19041)||!IsAuthorizedContext())throw new UnauthorizedAccessException("Advanced tracing requires a separately authorized elevated Windows context.");
        var snapshot=new Collector().Inspect(options with{Events=false,Network=false,Fingerprint=false},cancellation);
        using var identity=WindowsIdentity.GetCurrent();
        var owner=identity.User??throw new InvalidOperationException("Current identity unavailable");
        uint ownerSession=Native.Session();
        var known=snapshot.Processes.ToDictionary(p=>p.ProcessId);
        var key=RandomNumberGenerator.GetBytes(32);
        var evidence=new List<Observation>();
        var flows=new Dictionary<string,TraceTraffic>(StringComparer.Ordinal);
        var buckets=new Dictionary<string,TransferBucket>(StringComparer.Ordinal);
        var pendingIo=new Dictionary<ulong,(AppProcess App,DateTimeOffset Time,string Category,int Requested,bool Read)>();
        var folders=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        int dropped=0,unresolved=0,errors=0,completedIo=0;
        void AddFolder(string category,string? path){
            if(string.IsNullOrWhiteSpace(path)||path.Length<3||path[1]!=':'||path[2]!='\\')return;
            folders[path]=category;if(Native.DeviceAlias(path) is {} alias)folders[alias]=category;
        }
        AddFolder("documents",Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        AddFolder("desktop",Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        AddFolder("pictures",Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
        string profile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if(profile.Length>0)AddFolder("downloads",Path.Combine(profile,"Downloads"));
        if(options.ProtectedFolder is {} custom)AddFolder("custom-folder",Path.GetFullPath(custom));
        string Token(string value)=>Convert.ToHexString(HMACSHA256.HashData(key,Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
        DateTimeOffset Time(DateTime value)=>new(value.ToUniversalTime());
        AppProcess? Find(int pid,DateTimeOffset time)=>known.TryGetValue(pid,out var app)&&time>=app.Started?app:null;
        void Observe(AppProcess app,DateTimeOffset time,string signal,string category,long? bytes=null){
            if(evidence.Count>=20000){dropped++;return;}
            evidence.Add(new(app.App,app.ProcessId,app.Instance,time,"ETW",signal,category,Attribution:"etw-pid-lifecycle",ObservedBytes:bytes));
        }
        void Safe(Action action){try{action();}catch{errors++;}}
        void FileActivity(int pid,DateTime time,string path,bool read,ulong irp,int requested){
            if(Find(pid,Time(time)) is not {} app)return;
            if(string.IsNullOrEmpty(path)){unresolved++;return;}
            var category=folders.OrderByDescending(f=>f.Key.Length).FirstOrDefault(f=>Collector.Inside(path,f.Key)).Value;
            if(category!=null){
                Observe(app,Time(time),read?"file-read-request-observed":"file-write-request-observed",category,requested>=0?requested:null);
                if(irp==0||requested<0)return;
                if(pendingIo.Remove(irp))unresolved++;
                if(pendingIo.Count>=4096){dropped++;return;}
                pendingIo[irp]=(app,Time(time),category,requested,read);
            }
        }
        void RegistryActivity(int pid,DateTime time,string path,bool query){
            if(Find(pid,Time(time)) is not {} app)return;
            if(string.IsNullOrEmpty(path)){unresolved++;return;}
            if(Collector.RegistryCategory(path) is {} category)Observe(app,Time(time),query?"registry-query-observed":"registry-set-observed",category);
        }
        void Traffic(int pid,DateTime timestamp,IPAddress remote,int remotePort,IPAddress local,int localPort,string protocol,int size,string kind){
            var time=Time(timestamp);
            if(Find(pid,time) is not {} app)return;
            if(size<0||remotePort<0||remotePort>65535||localPort<0||localPort>65535){errors++;return;}
            var token=Token("destination|"+remote);
            string flowKey=Token($"flow|{app.Instance}|{protocol}|{local}|{localPort}|{remote}|{remotePort}");
            if(!flows.TryGetValue(flowKey,out var flow)){
                if(flows.Count>=4000){dropped++;return;}
                flow=new(app.App,pid,app.Instance,protocol,Collector.Category(remote),token,remotePort,0,0,0,0,time,time,flowKey);
            }
            if(kind is "send" or "receive"){
                string bucketKey=flowKey+"|"+time.ToUnixTimeSeconds();
                if(!buckets.TryGetValue(bucketKey,out var bucket)){
                    if(buckets.Count>=20000){dropped++;return;}
                    bucket=new(app.App,pid,app.Instance,protocol,flow.AddressCategory,token,remotePort,time,time,0,0);
                }
                buckets[bucketKey]=bucket with{FirstSeen=time<bucket.FirstSeen?time:bucket.FirstSeen,LastSeen=time>bucket.LastSeen?time:bucket.LastSeen,SendBytes=checked(bucket.SendBytes+(kind=="send"?size:0)),ReceiveBytes=checked(bucket.ReceiveBytes+(kind=="receive"?size:0))};
            }
            // A tuple may be reused. Mark observed boundaries without claiming
            // immutable socket identity or continuous duration.
            flows[flowKey]=flow with{ObservedSendBytes=checked(flow.ObservedSendBytes+(kind=="send"?size:0)),ObservedReceiveBytes=checked(flow.ObservedReceiveBytes+(kind=="receive"?size:0)),SendEvents=checked(flow.SendEvents+(kind=="send"?1:0)),ReceiveEvents=checked(flow.ReceiveEvents+(kind=="receive"?1:0)),FirstSeen=time<flow.FirstSeen?time:flow.FirstSeen,LastSeen=time>flow.LastSeen?time:flow.LastSeen,StartObserved=flow.StartObserved||kind=="start",EndObserved=flow.EndObserved||kind=="end"};
        }
        using var session=new TraceEventSession("ShadowAI-"+Guid.NewGuid().ToString("N"),TraceEventSessionOptions.Create|TraceEventSessionOptions.NoRestartOnCreate){StopOnDispose=true,BufferSizeMB=32,StackCompression=false};
        var start=DateTimeOffset.UtcNow;
        session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process|KernelTraceEventParser.Keywords.ImageLoad|KernelTraceEventParser.Keywords.FileIO|KernelTraceEventParser.Keywords.FileIOInit|KernelTraceEventParser.Keywords.Registry|KernelTraceEventParser.Keywords.NetworkTCPIP);
        using var source=session.Source;
        var kernel=source.Kernel;
        kernel.ProcessStart+=data=>Safe(()=>{
            var time=Time(data.TimeStamp);
            if(known.TryGetValue(data.ProcessID,out var existing)&&existing.Started>time)return;
            known.Remove(data.ProcessID);
            string image=Path.GetFileName(data.ImageFileName);
            string? family=null;int depth=0;int? parentPid=null;
            if(Collector.Catalog.TryGetValue(image,out var recognized))family=recognized;
            else if(image.Equals(options.ExactProcess,StringComparison.OrdinalIgnoreCase))family="User selected application";
            else if(options.Descendants&&Find(data.ParentID,time) is {} parent&&parent.LineageDepth<4){family=parent.App;depth=parent.LineageDepth+1;parentPid=parent.ProcessId;}
            if(family==null)return;
            var native=Native.Inspect(data.ProcessID,owner,ownerSession);
            if(native==null||!Path.GetFileName(native.Path).Equals(image,StringComparison.OrdinalIgnoreCase)||Math.Abs((native.Started-time).TotalSeconds)>2){unresolved++;return;}
            if(known.Count>=256){dropped++;return;}
            var app=new AppProcess(family,native.Pid,Collector.Instance(native),depth==0?"etw-current-user-name-hint":"etw-current-user-lineage-hint",native.Started,null,null,null,null,parentPid,depth);
            known[native.Pid]=app;Observe(app,time,"process-start-observed","lifecycle");
        });
        kernel.ProcessStop+=data=>Safe(()=>{
            if(Find(data.ProcessID,Time(data.TimeStamp)) is not {} app)return;
            Observe(app,Time(data.TimeStamp),"process-stop-observed","lifecycle");known.Remove(data.ProcessID);
        });
        kernel.ImageLoad+=data=>Safe(()=>{if(Find(data.ProcessID,Time(data.TimeStamp)) is {} app)Observe(app,Time(data.TimeStamp),"image-load-observed","module-image");});
        kernel.FileIORead+=data=>Safe(()=>FileActivity(data.ProcessID,data.TimeStamp,data.FileName,true,(ulong)data.IrpPtr,data.IoSize));
        kernel.FileIOWrite+=data=>Safe(()=>FileActivity(data.ProcessID,data.TimeStamp,data.FileName,false,(ulong)data.IrpPtr,data.IoSize));
        kernel.FileIOOperationEnd+=data=>Safe(()=>{
            if(!pendingIo.Remove((ulong)data.IrpPtr,out var request))return;
            var time=Time(data.TimeStamp);
            ulong actual=(ulong)data.ExtraInfo;
            if(time<request.Time||time-request.Time>TimeSpan.FromSeconds(30)||data.NtStatus!=0||actual>(ulong)request.Requested){unresolved++;return;}
            completedIo++;
            Observe(request.App,time,request.Read?"file-read-completed-observed":"file-write-completed-observed",request.Category,(long)actual);
        });
        kernel.RegistryQueryValue+=data=>Safe(()=>RegistryActivity(data.ProcessID,data.TimeStamp,data.KeyName,true));
        kernel.RegistrySetValue+=data=>Safe(()=>RegistryActivity(data.ProcessID,data.TimeStamp,data.KeyName,false));
        kernel.TcpIpSend+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp4",data.size,"send"));
        kernel.TcpIpRecv+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.saddr,data.sport,data.daddr,data.dport,"tcp4",data.size,"receive"));
        kernel.TcpIpSendIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp6",data.size,"send"));
        kernel.TcpIpRecvIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.saddr,data.sport,data.daddr,data.dport,"tcp6",data.size,"receive"));
        kernel.UdpIpSend+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"udp4",data.size,"send"));
        kernel.UdpIpRecv+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.saddr,data.sport,data.daddr,data.dport,"udp4",data.size,"receive"));
        kernel.UdpIpSendIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"udp6",data.size,"send"));
        kernel.UdpIpRecvIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.saddr,data.sport,data.daddr,data.dport,"udp6",data.size,"receive"));
        kernel.TcpIpConnect+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp4",0,"start"));
        kernel.TcpIpConnectIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp6",0,"start"));
        kernel.TcpIpDisconnect+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp4",0,"end"));
        kernel.TcpIpDisconnectIPV6+=data=>Safe(()=>Traffic(data.ProcessID,data.TimeStamp,data.daddr,data.dport,data.saddr,data.sport,"tcp6",0,"end"));
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(cancellation);limit.CancelAfter(duration);
        using var stop=limit.Token.Register(()=>{try{session.Stop();}catch{}});
        ready?.Invoke();
        bool processed=source.Process();
        int lost=source.EventsLost;
        string status=lost>0||dropped>0||errors>0?"partial":cancellation.IsCancellationRequested?"user-stopped":limit.IsCancellationRequested?"bounded-window-complete":"interrupted";
        if(!processed&&!limit.IsCancellationRequested)status="interrupted";
        return new(1,start,DateTimeOffset.UtcNow,evidence.ToArray(),flows.Values.ToArray(),[
            new SourceHealth("advanced-etw",status,evidence.Count),
            new SourceHealth("etw-reported-events-lost",lost==0?"none-reported":"loss-reported",lost),
            new SourceHealth("etw-local-cap-drops",dropped==0?"none":"partial",dropped),
            new SourceHealth("etw-unresolved-attribution-or-path",unresolved==0?"none-observed":"partial",unresolved),
            new SourceHealth("etw-conversion-errors",errors==0?"none":"partial",errors),
            new SourceHealth("etw-traffic-event-size-accounting","observed-only",flows.Count),
            new SourceHealth("etw-file-completion-correlation","observed-only",completedIo,pendingIo.Count),
            new SourceHealth("etw-seed-processes",snapshot.Coverage.First(x=>x.Source=="processes").Status,snapshot.Processes.Length)
        ],Buckets:buckets.Values.ToArray());
    }
}
