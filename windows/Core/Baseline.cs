using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace ShadowAI.Core;
public sealed record BaselineFamily(string App,string[] Hashes,string[] Events,string[]? Services=null);
public sealed record ReviewedBaseline(int SchemaVersion,DateTimeOffset CapturedAt,BaselineFamily[] Families);
public sealed record Change(string App,string Signal,string Explanation);
public static class Baseline
{
    static readonly HashSet<string> Families=new(StringComparer.Ordinal){"Claude","ChatGPT","Codex","Cursor","Windsurf","Copilot","Ollama","LM Studio","Jan","Perplexity","Grok"};
    static readonly Dictionary<string,string[]> Allowed=new(StringComparer.Ordinal){
        ["Security|audited-file-read-or-list"]=["documents","desktop","pictures","downloads"],
        ["Security|audited-registry-query"]=["device-identity","security-configuration","network-configuration"],
        ["Security-WFP|outbound-connection-permitted"]=["loopback","local-or-private","non-private-address","special"],
        ["Sysmon|outbound-connection-observed"]=["loopback","local-or-private","non-private-address","special"],
        ["Sysmon|module-load-observed"]=["reported-signed","reported-unsigned","unknown"],
        ["Sysmon|registry-change-observed"]=["device-identity","security-configuration","network-configuration"],
        ["Sysmon|dns-query-observed"]=["dns-query","known-ai-domain","other-domain"]
    };
    static readonly HashSet<string> ServiceNames=new(StringComparer.Ordinal){"OpenAI","Anthropic","Cursor","Windsurf","Perplexity","Ollama","LM Studio","Microsoft Copilot","Google"};
    static bool Hash(string? value)=>value!=null&&Regex.IsMatch(value,@"\A[0-9a-f]{64}\z");
    static bool Event(string? value)
    {
        if(value==null||value.Length>128)return false;
        var pieces=value.Split('|');
        return pieces.Length==3&&Allowed.TryGetValue(pieces[0]+"|"+pieces[1],out var cats)&&cats.Contains(pieces[2],StringComparer.Ordinal);
    }
    public static ReviewedBaseline Capture(Snapshot snapshot)
    {
        if(!snapshot.Coverage.Any(x=>x.Source=="processes"&&x.Status=="snapshot-only"))throw new InvalidOperationException("Complete process snapshot required");
        var result=new ReviewedBaseline(1,snapshot.CapturedAt,snapshot.Processes.Where(x=>Families.Contains(x.App)).GroupBy(x=>x.App).Select(g=>new BaselineFamily(g.Key,g.Select(x=>x.Fingerprint).Where(Hash).Select(x=>x!).Distinct().Order().ToArray(),snapshot.Events.Where(x=>x.App==g.Key).Select(x=>x.Source+"|"+x.Signal+"|"+x.Category).Where(Event).Distinct().Order().ToArray(),snapshot.Connections.Where(x=>x.App==g.Key&&x.ServiceHint!=null&&ServiceNames.Contains(x.ServiceHint)).Select(x=>x.ServiceHint!).Distinct().Order().ToArray())).ToArray());
        Validate(result);return result;
    }
    static void Validate(ReviewedBaseline b)
    {
        if(b.SchemaVersion!=1||b.Families==null||b.Families.Length==0||b.Families.Length>Families.Count)throw new InvalidDataException("Invalid baseline");
        var seen=new HashSet<string>();
        foreach(var f in b.Families){
            if(f==null||!Families.Contains(f.App)||!seen.Add(f.App)||f.Hashes==null||f.Hashes.Length>128||!f.Hashes.All(Hash)||f.Events==null||f.Events.Length>64||!f.Events.All(Event)||(f.Services!=null&&(f.Services.Length>ServiceNames.Count||!f.Services.All(ServiceNames.Contains))))throw new InvalidDataException("Invalid baseline family");
        }
    }
    public static ReviewedBaseline Import(string path)
    {
        if(path.Length<3||path[1]!=':'||path[2]!='\\'||new DriveInfo(path[..3]).DriveType!=DriveType.Fixed)throw new InvalidDataException("Fixed local file required");
        var info=new FileInfo(path);
        if(!info.Exists||info.Length>262144||(info.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Invalid baseline file");
        for(var dir=info.Directory;dir!=null;dir=dir.Parent)if((dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Redirected baseline path");
        using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length>262144)throw new InvalidDataException("Baseline too large");
        byte[] bytes=new byte[(int)stream.Length];stream.ReadExactly(bytes);
        var b=JsonSerializer.Deserialize<ReviewedBaseline>(bytes,new JsonSerializerOptions{MaxDepth=8,UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow})??throw new InvalidDataException("Invalid baseline");
        Validate(b);return b;
    }
    public static Change[] Compare(ReviewedBaseline baseline,Snapshot snapshot)
    {
        Validate(baseline);var current=Capture(snapshot);var changes=new List<Change>();
        foreach(var f in current.Families){
            var old=baseline.Families.SingleOrDefault(x=>x.App==f.App);
            if(old==null){changes.Add(new(f.App,"new-family","Family not in reviewed sample."));continue;}
            if(old.Hashes.Length>0&&f.Hashes.Except(old.Hashes).Any())changes.Add(new(f.App,"new-file-hash","Check authorized updates; not proof of tampering."));
            foreach(string service in (f.Services??[]).Except(old.Services??[]))changes.Add(new(f.App,"new-service-hint",service+"; not authenticated destination identity."));
            foreach(string e in f.Events.Except(old.Events))changes.Add(new(f.App,"new-event-category",e+"; source coverage may differ."));
        }
        return changes.ToArray();
    }
}
