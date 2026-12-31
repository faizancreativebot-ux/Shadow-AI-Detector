using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;
using System.Globalization;
using System.IO;

namespace ShadowAI.Core;
public sealed class Collector
{
    internal static readonly Dictionary<string,string> Catalog=new(StringComparer.OrdinalIgnoreCase)
    {
        ["claude.exe"]="Claude",["chatgpt.exe"]="ChatGPT",["codex.exe"]="Codex",["cursor.exe"]="Cursor",
        ["windsurf.exe"]="Windsurf",["copilot.exe"]="Copilot",["ollama.exe"]="Ollama",["ollama app.exe"]="Ollama",
        ["lm studio.exe"]="LM Studio",["jan.exe"]="Jan",["perplexity.exe"]="Perplexity",["grok.exe"]="Grok"
    };
    readonly byte[] key=RandomNumberGenerator.GetBytes(32);
    internal static string Category(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        if(IPAddress.IsLoopback(ip))return "loopback";
        byte[] b=ip.GetAddressBytes();
        if(b.Length==4)
        {
            if(b[0]==0||b[0]>=224)return "special";
            if(b[0]==10||b[0]==127||b[0]==172&&b[1]>=16&&b[1]<=31||b[0]==192&&b[1]==168||b[0]==169&&b[1]==254||b[0]==100&&b[1]>=64&&b[1]<=127)return "local-or-private";
        }
        else
        {
            if(ip.Equals(IPAddress.IPv6Any)||ip.IsIPv6Multicast)return "special";
            if(ip.IsIPv6LinkLocal||ip.IsIPv6SiteLocal||(b[0]&254)==252)return "local-or-private";
        }
        return "non-private-address";
    }
    string TokenText(string value)=>Convert.ToHexString(HMACSHA256.HashData(key,Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    string Token(IPAddress address)=>TokenText("destination|"+address);
    static readonly Dictionary<string,string> Services=new(StringComparer.OrdinalIgnoreCase){
        ["openai.com"]="OpenAI",["chatgpt.com"]="OpenAI",["anthropic.com"]="Anthropic",["claude.ai"]="Anthropic",
        ["cursor.com"]="Cursor",["windsurf.com"]="Windsurf",["perplexity.ai"]="Perplexity",["ollama.com"]="Ollama",
        ["lmstudio.ai"]="LM Studio",["copilot.microsoft.com"]="Microsoft Copilot",["generativelanguage.googleapis.com"]="Google"};
    internal static string? Service(string host)
    {
        host=host.TrimEnd('.');
        foreach(var (domain,service) in Services)
            if(host.Equals(domain,StringComparison.OrdinalIgnoreCase)||host.EndsWith("."+domain,StringComparison.OrdinalIgnoreCase))return service;
        return null;
    }
    internal static string? CorrelatedService(Flow flow,IEnumerable<Observation> events)
    {
        var hints=events.Where(e=>e.Instance==flow.Instance&&e.Signal=="outbound-connection-observed"&&e.DestinationToken==flow.DestinationToken&&e.RemotePort==flow.RemotePort&&e.ServiceHint!=null).Select(e=>e.ServiceHint).Distinct().ToArray();
        return hints.Length==1?hints[0]:hints.Length>1?"ambiguous":null;
    }
    internal static string Instance(Native.Identity p)=>p.Pid+":"+p.Started.UtcTicks;
    static bool EqualPath(string candidate,string path)=>candidate.Equals(path,StringComparison.OrdinalIgnoreCase)||candidate.Equals(Native.DeviceAlias(path),StringComparison.OrdinalIgnoreCase);
    internal static bool Inside(string candidate,string folder)
    {
        string root=folder.TrimEnd('\\');
        return candidate.Equals(root,StringComparison.OrdinalIgnoreCase)||candidate.StartsWith(root+"\\",StringComparison.OrdinalIgnoreCase);
    }
    internal static string? RegistryCategory(string obj)
    {
        if(Regex.IsMatch(obj,@"\\(?:Cryptography|HardwareConfig|Hardware)(?:\\|$)",RegexOptions.IgnoreCase))return "device-identity";
        if(Regex.IsMatch(obj,@"\\(?:BitLocker|SecureBoot|Windows Defender|Security Center|TPM)(?:\\|$)",RegexOptions.IgnoreCase))return "security-configuration";
        if(Regex.IsMatch(obj,@"\\(?:Tcpip|WinHttp|Internet Settings|NetworkList)(?:\\|$)",RegexOptions.IgnoreCase))return "network-configuration";
        return null;
    }
    static uint? Number(string? value)
    {
        if(value is null)return null;
        if(value.StartsWith("0x",StringComparison.OrdinalIgnoreCase))
            return uint.TryParse(value[2..],NumberStyles.HexNumber,CultureInfo.InvariantCulture,out uint hex)?hex:null;
        return uint.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out uint n)?n:null;
    }
    static (string?,string?,string?,string?) Fingerprint(string path)
    {
        try
        {
            if(path.Length<3||path[1]!=':'||path[2]!='\\'||new DriveInfo(path[..3]).DriveType!=DriveType.Fixed)return(null,null,null,null);
            var file=new FileInfo(path);
            if(!file.Exists||file.Length>268435456||(file.Attributes&FileAttributes.ReparsePoint)!=0)return(null,null,null,null);
            for(var dir=file.Directory;dir!=null;dir=dir.Parent)if((dir.Attributes&FileAttributes.ReparsePoint)!=0)return(null,null,null,null);
            using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(stream.Length>268435456)return(null,null,null,null);
            string hash=Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            string? v=FileVersionInfo.GetVersionInfo(path).FileVersion;
            var trust=ShadowAI.NativeSupport.VerifyFile(path);
            return(hash,v!=null&&Regex.IsMatch(v,@"\A[0-9][0-9. ,]{0,63}\z")?v:null,trust.Status,trust.Publisher);
        }
        catch{return(null,null,null,null);}
    }
    public Snapshot Inspect(Options options,CancellationToken cancellation=default)
    {
        if(options.ExactProcess is not null&&!Regex.IsMatch(options.ExactProcess,@"\A[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,79}\.exe\z",RegexOptions.IgnoreCase))throw new ArgumentException("Exact executable basename required.");
        if(options.ProtectedFolder is not null&&(!Regex.IsMatch(options.ProtectedFolder,@"\A[A-Za-z]:\\")||options.ProtectedFolder.Contains("..")||options.ProtectedFolder.IndexOfAny(['*','?'])>=0))throw new ArgumentException("Absolute local folder required.");
        var captured=DateTimeOffset.UtcNow;
        using var identity=WindowsIdentity.GetCurrent();
        var owner=identity.User??throw new InvalidOperationException("Current identity unavailable");
        uint session=Native.Session();
        var processes=new List<AppProcess>();
        var native=new Dictionary<int,Native.Identity>();
        var metadata=new Dictionary<string,(string?,string?,string?,string?)>(StringComparer.OrdinalIgnoreCase);
        var coverage=new List<SourceHealth>();
        int skipped=0;
        bool capped=false;
        Native.ProcessHint[] all;
        try{all=Native.ProcessHints();}
        catch{all=[];coverage.Add(new("process-enumeration","unavailable",0));}
        var hints=all.ToDictionary(x=>x.Pid);
        bool Add(Native.ProcessHint hint,string app,int depth,AppProcess? parent)
        {
            cancellation.ThrowIfCancellationRequested();
            Native.Identity? n;
            try{n=Native.Inspect(hint.Pid,owner,session);}catch{skipped++;return false;}
            if(n is null||!Path.GetFileName(n.Path).Equals(hint.Exe,StringComparison.OrdinalIgnoreCase)){skipped++;return false;}
            if(parent!=null&&n.Started<parent.Started){skipped++;return false;}
            if(options.Fingerprint&&!metadata.ContainsKey(n.Path)&&metadata.Count<8)metadata[n.Path]=Fingerprint(n.Path);
            metadata.TryGetValue(n.Path,out var meta);
            native[n.Pid]=n;
            processes.Add(new(app,n.Pid,Instance(n),depth==0?"current-user-name-hint":"current-user-lineage-hint",n.Started,meta.Item1,meta.Item2,meta.Item3,meta.Item4,parent?.ProcessId,depth));
            return true;
        }
        foreach(var hint in all)
        {
            cancellation.ThrowIfCancellationRequested();
            if(!Catalog.TryGetValue(hint.Exe,out var app))
            {
                if(!hint.Exe.Equals(options.ExactProcess,StringComparison.OrdinalIgnoreCase))continue;
                app="User selected application";
            }
            if(processes.Count>=64){capped=true;break;}
            Add(hint,app,0,null);
        }
        for(int depth=1;options.Descendants&&depth<=4;depth++)
        {
            var parents=processes.Where(x=>x.LineageDepth==depth-1).ToDictionary(x=>x.ProcessId);
            foreach(var hint in all)
            {
                if(native.ContainsKey(hint.Pid)||hint.Parent==hint.Pid||!parents.TryGetValue(hint.Parent,out var parent))continue;
                if(processes.Count(x=>x.LineageDepth>0)>=64){capped=true;break;}
                Add(hint,parent.App,depth,parent);
            }
        }
        var indexed=processes.ToDictionary(x=>x.ProcessId);
        for(int i=0;i<processes.Count;i++)
        {
            var child=processes[i];
            if(hints.TryGetValue(child.ProcessId,out var hint)&&hint.Parent!=child.ProcessId&&indexed.TryGetValue(hint.Parent,out var parent)&&parent.Started<=child.Started)
                processes[i]=child with{ParentProcessId=parent.ProcessId};
        }
        coverage.Add(new("lineage",options.Descendants?"bounded-current-user-descendants":"recognized-parent-hints",processes.Count(x=>x.ParentProcessId!=null)));
        coverage.Add(new("processes",all.Length==0?"unavailable":capped?"capped":skipped>0?"partial":"snapshot-only",processes.Count,skipped));
        coverage.Add(new("binary-metadata",options.Fingerprint?"bounded-on-disk-hashes":"not-requested",metadata.Values.Count(x=>x.Item1!=null)));
        var byPid=processes.ToDictionary(x=>x.ProcessId);
        var flows=new List<Flow>();
        bool StillCurrent(int pid)
        {
            try{return native.TryGetValue(pid,out var n)&&Native.Inspect(pid,owner,session) is {} current&&current.Started==n.Started&&current.Path.Equals(n.Path,StringComparison.OrdinalIgnoreCase);}
            catch{return false;}
        }
        foreach(int family in new[]{2,23})
        {
            string source=family==2?"tcp4":"tcp6";
            if(!options.Network){coverage.Add(new(source,"not-requested",0));continue;}
            int start=flows.Count;bool limit=false;
            try
            {
                foreach(var row in Native.Tcp(family))
                {
                    cancellation.ThrowIfCancellationRequested();
                    if(!byPid.TryGetValue(row.Pid,out var app)||!StillCurrent(row.Pid))continue;
                    if(flows.Count>=2000){limit=true;break;}
                    flows.Add(new(app.App,row.Pid,app.Instance,Category(row.Remote),row.Port,Token(row.Remote),row.Protocol,ConnectionToken:TokenText($"socket|{app.Instance}|{row.Protocol}|{row.Local}|{row.LocalPort}|{row.Remote}|{row.Port}")));
                }
                coverage.Add(new(source,limit?"capped":"snapshot-only",flows.Count-start));
            }
            catch(OperationCanceledException){throw;}
            catch{coverage.Add(new(source,"unavailable-or-partial",flows.Count-start));}
        }
        var events=new List<Observation>();
        var folders=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        void AddFolder(string category,string? path)
        {
            if(string.IsNullOrWhiteSpace(path)||!Regex.IsMatch(path,@"\A[A-Za-z]:\\"))return;
            folders[path]=category;
            if(Native.DeviceAlias(path) is {} alias)folders[alias]=category;
        }
        AddFolder("documents",Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        AddFolder("desktop",Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        AddFolder("pictures",Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
        var profile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if(profile.Length>0)AddFolder("downloads",Path.Combine(profile,"Downloads"));
        if(options.ProtectedFolder is {} custom)AddFolder("custom-folder",Path.GetFullPath(custom));
        string? Folder(string path)=>folders.OrderByDescending(x=>x.Key.Length).FirstOrDefault(x=>Inside(path,x.Key)).Value;
        foreach(var (channel,source,query) in new[]{
            ("Security","Security","*[System[(EventID=4663) and TimeCreated[timediff(@SystemTime) <= 900000]]]"),
            ("Security","Security-WFP","*[System[(EventID=5156) and TimeCreated[timediff(@SystemTime) <= 900000]]]"),
            ("Microsoft-Windows-Sysmon/Operational","Sysmon","*[System[(EventID=3 or EventID=7 or EventID=12 or EventID=13 or EventID=14 or EventID=22) and TimeCreated[timediff(@SystemTime) <= 900000]]]"),
            ("Microsoft-Windows-WMI-Activity/Operational","WMI","*[System[(EventID=5858) and TimeCreated[timediff(@SystemTime) <= 900000]]]")
        })
        {
            if(!options.Events){coverage.Add(new(source,"not-requested",0));continue;}
            int scanned=0,errors=0,start=events.Count;
            string status="sampled-configuration-unknown";
            try
            {
                using var reader=new EventLogReader(new EventLogQuery(channel,PathType.LogName,query){ReverseDirection=true});
                while(scanned<1000)
                {
                    cancellation.ThrowIfCancellationRequested();
                    using var record=reader.ReadEvent(TimeSpan.FromMilliseconds(500));
                    if(record==null)break;
                    scanned++;
                    try
                    {
                        if(record.TimeCreated is not {} rawTime)continue;
                        var time=new DateTimeOffset(rawTime.ToUniversalTime());
                        string xml=record.ToXml();
                        if(xml.Length>262144){errors++;continue;}
                        var fields=XDocument.Parse(xml).Descendants().Where(x=>x.Name.LocalName=="EventData").Elements().Where(x=>x.Name.LocalName=="Data"&&x.Attribute("Name")!=null).ToDictionary(x=>x.Attribute("Name")!.Value,x=>x.Value,StringComparer.OrdinalIgnoreCase);
                        string Field(string k)=>fields.GetValueOrDefault(k,"");
                        uint? n=Number(Field(source=="WMI"?"ClientProcessId":"ProcessId"));
                        if(n is null||n>int.MaxValue||!byPid.TryGetValue((int)n,out var app)||time<app.Started||!StillCurrent((int)n))continue;
                        string? category=null,signal=null,destination=null,service=null;int? remotePort=null;
                        if(source=="Security"&&record.Id==4663&&Field("SubjectUserSid")==owner.Value&&EqualPath(Field("ProcessName"),native[(int)n].Path)&&(Number(Field("AccessMask"))&1)==1)
                        {
                            if(Field("ObjectType")=="File"){category=Folder(Field("ObjectName"));signal="audited-file-read-or-list";}
                            if(Field("ObjectType")=="Key")
                            {
                                category=RegistryCategory(Field("ObjectName"));
                                signal="audited-registry-query";
                            }
                        }
                        else if(source=="Security-WFP"&&record.Id==5156&&EqualPath(Field("Application"),native[(int)n].Path)&&Field("Direction")=="%%14593"&&IPAddress.TryParse(Field("DestAddress"),out var permitted))
                        {category=Category(permitted);signal="outbound-connection-permitted";}
                        else if(source=="WMI"&&record.Id==5858)
                        {
                            if(Regex.IsMatch(Field("Operation"),@"\bWin32_(BIOS|BaseBoard|ComputerSystemProduct|Processor|DiskDrive|PhysicalMemory)\b",RegexOptions.IgnoreCase))category="hardware-query-diagnostic";
                            else if(Regex.IsMatch(Field("Operation"),@"\b(?:Win32_OperatingSystem|Win32_ComputerSystem|Win32_NetworkAdapterConfiguration|Win32_Tpm|Win32_EncryptableVolume|AntiVirusProduct)\b",RegexOptions.IgnoreCase))category="system-query-diagnostic";
                            signal="wmi-error-diagnostic";
                        }
                        else if(source=="Sysmon"&&EqualPath(Field("Image"),native[(int)n].Path))
                        {
                            if(record.Id==3&&Field("Initiated").Equals("true",StringComparison.OrdinalIgnoreCase)&&IPAddress.TryParse(Field("DestinationIp"),out var ip)){category=Category(ip);signal="outbound-connection-observed";destination=Token(ip);service=Service(Field("DestinationHostname"));if(Number(Field("DestinationPort")) is {} port&&port<=65535)remotePort=(int)port;}
                            if(record.Id==7){category=Field("Signed").ToLowerInvariant() switch{"true"=>"reported-signed","false"=>"reported-unsigned",_=>"unknown"};signal="module-load-observed";}
                            if(record.Id is 12 or 13 or 14){category=RegistryCategory(Field("TargetObject"));signal="registry-change-observed";}
                            if(record.Id==22){service=Service(Field("QueryName"));category=service==null?"other-domain":"known-ai-domain";signal="dns-query-observed";}
                        }
                        if(signal!=null&&category!=null)events.Add(new(app.App,app.ProcessId,app.Instance,time,source,signal,category,destination,remotePort,service,source=="WMI"?"pid-time-only":"pid-image-start"));
                    }
                    catch{errors++;}
                }
                if(scanned==1000)status="capped";
                else if(scanned==0)status="no-records-configuration-unknown";
                if(errors>0)status="partial-parse-errors";
            }
            catch(OperationCanceledException){throw;}
            catch{status="unavailable-or-partial";}
            coverage.Add(new(source,status,events.Count-start,errors));
        }
        coverage.Add(new("traffic-bytes","not-implemented",0));
        coverage.Add(new("continuous-etw","not-implemented",0));
        var installed=Inventory.Read(coverage,cancellation);
        var currentIds=processes.Where(p=>StillCurrent(p.ProcessId)).Select(p=>p.Instance).ToHashSet();
        events.RemoveAll(e=>!currentIds.Contains(e.Instance));
        flows.RemoveAll(f=>!currentIds.Contains(f.Instance));
        for(int i=0;i<flows.Count;i++)flows[i]=flows[i] with{ServiceHint=CorrelatedService(flows[i],events)};
        return new(2,captured,processes.ToArray(),flows.ToArray(),events.ToArray(),Assess(processes,events),coverage.ToArray(),installed);
    }
    public static AppGroup[] Group(Snapshot snapshot)=>snapshot.Processes.GroupBy(x=>x.App).OrderBy(x=>x.Key).Select(g=>new AppGroup(g.Key,g.Count(),g.Where(x=>x.Fingerprint!=null).Select(x=>x.Fingerprint).Distinct().Count(),string.Join(", ",g.Select(x=>x.Version).Where(x=>x!=null).Distinct()),string.Join(", ",g.Select(x=>x.SignatureStatus??"not-established").Distinct()))).ToArray();
    internal static Review[] Assess(IEnumerable<AppProcess> processes,IEnumerable<Observation> evidence)
    {
        var events=evidence.ToArray();
        return processes.Select(x=>x.App).Distinct().Order().Select(app=>{
            var rows=events.Where(x=>x.App==app).OrderBy(x=>x.Time).ToArray();
            var accesses=rows.Where(x=>x.Signal is "audited-file-read-or-list" or "audited-registry-query").ToArray();
            bool correlation=accesses.Any(a=>rows.Any(b=>b.Instance==a.Instance&&b.Signal=="outbound-connection-observed"&&b.Category=="non-private-address"&&b.Time>=a.Time&&b.Time-a.Time<=TimeSpan.FromSeconds(120)));
            if(correlation)return new Review(app,"review-correlation","Audited access preceded an observed external connection; no transfer content established.");
            if(accesses.Length>0)return new Review(app,"review-observed-access","Determine whether audited resource access was authorized.");
            if(rows.Any(x=>x.Signal=="wmi-error-diagnostic")&&rows.All(x=>x.Signal=="wmi-error-diagnostic"))return new Review(app,"diagnostic-only","Weak PID/time WMI error evidence; not proof of a successful query.");
            if(rows.Any(x=>x.Signal=="module-load-observed"&&x.Category=="reported-unsigned"))return new Review(app,"review-module-hint","Verify reported unsigned module with authorized security tooling.");
            return new Review(app,rows.Length>0?"observations-only":"insufficient-telemetry","No safety or disclosure verdict; review coverage.");
        }).ToArray();
    }
}
