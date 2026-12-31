namespace ShadowAI.Core;
public sealed record ExposurePolicy(string[] ProtectedCategories,string[] ReviewAddressCategories,long MinimumObservedSendBytes=4096,int CorrelationSeconds=120,int CollectionReviewCount=5)
{
    public static ExposurePolicy Default=>new(["documents","desktop","pictures","downloads","custom-folder"],["non-private-address","local-or-private"]);
}
public sealed record Investigation(string App,int ProcessId,string Instance,string Rule,string Severity,string Confidence,string State,string Explanation,string RecommendedAction,DateTimeOffset FirstSeen,DateTimeOffset LastSeen,Observation[] Evidence,TransferBucket[] Transfers,string Disclosure="not-established");
public sealed record InvestigationResult(Investigation[] Investigations,bool CoverageDegraded,string CoverageExplanation);
public static class Exposure
{
    static readonly HashSet<string> Categories=new(StringComparer.Ordinal){"documents","desktop","pictures","downloads","custom-folder"};
    public static void Validate(ExposurePolicy policy)
    {
        if(policy.ProtectedCategories==null||policy.ProtectedCategories.Length is <1 or >5||!policy.ProtectedCategories.All(Categories.Contains)||
           policy.ReviewAddressCategories==null||policy.ReviewAddressCategories.Length is <1 or >2||policy.ReviewAddressCategories.Any(x=>x is not ("non-private-address" or "local-or-private"))||
           policy.MinimumObservedSendBytes is <1 or >1073741824||policy.CorrelationSeconds is <1 or >600||policy.CollectionReviewCount is <2 or >100)
            throw new ArgumentException("Invalid review policy");
    }
    public static InvestigationResult Evaluate(TraceReport report,ExposurePolicy policy)
    {
        Validate(policy);
        // Counts and time are observational. Policy indicates review, not
        // permission or prohibition. Never infer disclosure from ETW alone.
        bool degraded=!report.Coverage.Any(x=>x.Source=="advanced-etw"&&x.Status is ("bounded-window-complete" or "user-stopped"))||
            report.Coverage.Any(x=>x.Status is "partial" or "loss-reported" or "interrupted" or "unavailable" or "capped")||
            report.Buckets==null;
        string confidence=degraded?"limited":"corroborated-observation";
        var result=new List<Investigation>();
        foreach(var group in report.Events.Where(x=>x.Time>=report.Started&&x.Time<=report.Ended).GroupBy(x=>x.Instance))
        {
            var events=group.OrderBy(x=>x.Time).ToArray();
            var first=events[0];
            var reads=events.Where(e=>policy.ProtectedCategories.Contains(e.Category)&&e.Signal is "file-read-request-observed" or "file-read-completed-observed").ToArray();
            // A request is not successful access. Require positive observed
            // completion before assigning suspected exposure. Bucket start must
            // be at/after completion; do not count earlier traffic in same bucket.
            var completed=reads.Where(e=>e.Signal=="file-read-completed-observed"&&e.ObservedBytes>0).ToArray();
            var outgoing=(report.Buckets??[]).Where(b=>b.Instance==first.Instance&&b.ProcessId==first.ProcessId&&b.App==first.App&&b.SendBytes>0&&
                b.FirstSeen>=report.Started&&b.LastSeen<=report.Ended&&b.LastSeen>=b.FirstSeen&&policy.ReviewAddressCategories.Contains(b.AddressCategory)).ToArray();
            var relevant=completed.Where(e=>e.ProcessId==first.ProcessId&&e.App==first.App).ToArray();
            var matchedReads=new HashSet<Observation>();
            var matching=outgoing.Where(b=>{
                int lo=0,hi=relevant.Length;
                while(lo<hi){int mid=lo+(hi-lo)/2;if(relevant[mid].Time<=b.FirstSeen)lo=mid+1;else hi=mid;}
                if(lo==0||b.LastSeen-relevant[lo-1].Time>TimeSpan.FromSeconds(policy.CorrelationSeconds))return false;
                matchedReads.Add(relevant[lo-1]);return true;
            }).ToArray();
            if(matching.Length>0&&matching.Sum(b=>b.SendBytes)>=policy.MinimumObservedSendBytes)
            {
                var evidence=matchedReads.OrderBy(e=>e.Time).Take(100).ToArray();
                result.Add(new(first.App,first.ProcessId,first.Instance,"protected-access-outbound-volume","review-high",confidence,"suspected-exposure",
                    "Positive file completion evidence preceded non-loopback outbound event-size observations in the same process instance. Content and authorization remain unverified.",
                    "Review the activity and approved destination policy; seek independent DLP or receiver evidence.",evidence.Min(x=>x.Time),matching.Max(x=>x.LastSeen),evidence,matching.Take(100).ToArray()));
            }
            else if(reads.Length>0)
            {
                result.Add(new(first.App,first.ProcessId,first.Instance,completed.Length>=policy.CollectionReviewCount?"repeated-protected-access":"protected-access-observed","review",completed.Length>0?confidence:"request-only","observed-activity",
                    completed.Length>0?"Protected resource completion observed; sufficient subsequent transfer evidence not established.":"Protected file request observed; successful read not established.",
                    "Check whether this matches the authorized task.",reads[0].Time,reads[^1].Time,reads.Take(100).ToArray(),[]));
            }
            var registry=events.Where(e=>e.Signal is "registry-query-observed" or "registry-set-observed"&&e.Category is "device-identity" or "security-configuration" or "network-configuration").ToArray();
            if(registry.Length>0)
                result.Add(new(first.App,first.ProcessId,first.Instance,"system-configuration-observation","review",degraded?"limited":"observed-operation","observed-activity",
                    "Categorized registry operation observed; this does not establish device fingerprinting or information disclosure.","Review whether the operation fits expected application behavior.",registry[0].Time,registry[^1].Time,registry.Take(100).ToArray(),[]));
        }
        return new(result.Take(256).ToArray(),degraded,degraded?"Some evidence sources or attribution may be incomplete; absence is not evidence of safety.":"Bounded observation window only; unobserved activity may remain.");
    }
}
