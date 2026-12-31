namespace ShadowAI.Core;
public sealed class SessionHistory
{
    readonly Dictionary<string,FlowHistory> flows=new(StringComparer.Ordinal);
    public int Dropped {get;private set;}
    public FlowHistory[] Update(Snapshot snapshot)
    {
        foreach(var f in snapshot.Connections)
        {
            if(f.ConnectionToken is not {} token)continue;
            if(flows.TryGetValue(token,out var old))
                flows[token]=old with{LastSeen=snapshot.CapturedAt,Observations=old.Observations+1};
            else if(flows.Count<4000)
                flows[token]=new(f.App,f.DestinationToken,token,f.RemotePort,f.Protocol,snapshot.CapturedAt,snapshot.CapturedAt,1);
            else Dropped++;
        }
        return flows.Values.OrderByDescending(x=>x.LastSeen).ToArray();
    }
    public static Change[] NetworkChanges(Snapshot? prior,Snapshot current)
    {
        if(prior==null)return [];
        var result=new List<Change>();
        foreach(string protocol in new[]{"tcp4","tcp6"}){
            if(!prior.Coverage.Any(x=>x.Source==protocol&&x.Status=="snapshot-only")||!current.Coverage.Any(x=>x.Source==protocol&&x.Status=="snapshot-only"))continue;
            foreach(var family in current.Connections.Where(x=>x.Protocol==protocol).GroupBy(x=>x.App)){
                var old=prior.Connections.Where(x=>x.App==family.Key&&x.Protocol==protocol).Select(x=>x.DestinationToken).ToHashSet();
                if(old.Count==0)continue;
                if(family.Any(x=>!old.Contains(x.DestinationToken)))result.Add(new(family.Key,"new-destination-observation","Destination token not in preceding sample; not a threat verdict."));
            }
        }
        return result.ToArray();
    }
}
