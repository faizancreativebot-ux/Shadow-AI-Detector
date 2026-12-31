using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
namespace ShadowAI.Core;
public sealed record RepositoryResult(int ExitCode,string Json);
public static class RepositoryScan
{
    static string LocalPath(string input,bool directory)
    {
        string full=Path.GetFullPath(input);
        if(full.Length<3||full[1]!=':'||full[2]!='\\'||new DriveInfo(full[..3]).DriveType!=DriveType.Fixed)throw new InvalidOperationException("Fixed local path required");
        FileSystemInfo info=directory?new DirectoryInfo(full):new FileInfo(full);
        if(!info.Exists||(info.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("Invalid local path");
        for(var parent=directory?new DirectoryInfo(full).Parent:new FileInfo(full).Directory;parent!=null;parent=parent.Parent)
            if((parent.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("Redirected path");
        return full;
    }
    public static async Task<RepositoryResult> Run(string nodePath,string bundledScanner,string target,CancellationToken cancellation=default)
    {
        string node=LocalPath(nodePath,false);
        if(!Path.GetFileName(node).Equals("node.exe",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Select a trusted installed Node.js executable");
        string scanner=LocalPath(bundledScanner,false);
        string folder=LocalPath(target,true);
        using var cts=CancellationTokenSource.CreateLinkedTokenSource(cancellation);cts.CancelAfter(TimeSpan.FromSeconds(120));
        var info=new ProcessStartInfo(node){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=true,WorkingDirectory=Path.GetDirectoryName(scanner)!};
        info.Environment.Remove("NODE_OPTIONS");info.Environment.Remove("NODE_PATH");
        foreach(string arg in new[]{scanner,"scan",folder,"--json"})info.ArgumentList.Add(arg);
        using var process=Process.Start(info)??throw new InvalidOperationException("Scanner launch failed");
        process.StandardInput.Close();
        async Task<string> Read(StreamReader reader,int limit){
            try{
                var result=new StringBuilder();char[] buffer=new char[8192];
                while(true){
                    int n=await reader.ReadAsync(buffer.AsMemory(),cts.Token);
                    if(n==0)return result.ToString();
                    if(result.Length>limit-n)throw new InvalidDataException("Scanner output exceeds limit");
                    result.Append(buffer,0,n);
                }
            }catch{cts.Cancel();throw;}
        }
        try{
            var stdout=Read(process.StandardOutput,16*1024*1024);
            var stderr=Read(process.StandardError,128*1024);
            await Task.WhenAll(stdout,stderr,process.WaitForExitAsync(cts.Token));
            if(process.ExitCode is not (0 or 2))throw new InvalidOperationException("Scanner failed");
            string json=await stdout;
            using var parsed=JsonDocument.Parse(json,new JsonDocumentOptions{MaxDepth=64});
            if(parsed.RootElement.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Invalid scanner report");
            return new(process.ExitCode,json);
        }finally{
            if(!process.HasExited){try{process.Kill(entireProcessTree:true);}catch{}}
        }
    }
}
