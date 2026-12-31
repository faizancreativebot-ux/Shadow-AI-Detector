namespace ShadowAI.Core;
public sealed record SourceHealth(string Source,string Status,int Count,int Skipped=0);
public sealed record AppProcess(string App,int ProcessId,string Instance,string Identity,DateTimeOffset Started,string? Fingerprint,string? Version,string? SignatureStatus,string? Publisher,int? ParentProcessId=null,int LineageDepth=0);
public sealed record Flow(string App,int ProcessId,string Instance,string AddressCategory,int RemotePort,string DestinationToken,string Protocol,long? BytesSent=null,long? BytesReceived=null);
public sealed record Observation(string App,int ProcessId,string Instance,DateTimeOffset Time,string Source,string Signal,string Category);
public sealed record Review(string App,string State,string Explanation,string Disclosure="not-established");
public sealed record Snapshot(int SchemaVersion,DateTimeOffset CapturedAt,AppProcess[] Processes,Flow[] Connections,Observation[] Events,Review[] Assessments,SourceHealth[] Coverage);
public sealed record Options(bool Network=false,bool Events=false,bool Fingerprint=false,string? ExactProcess=null,string? ProtectedFolder=null,bool Descendants=false);
public sealed record AppGroup(string App,int Processes,int DistinctHashes,string Versions,string SignatureStates);
