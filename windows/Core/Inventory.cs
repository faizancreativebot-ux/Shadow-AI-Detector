using Microsoft.Win32;
using System.Text.RegularExpressions;
namespace ShadowAI.Core;
public sealed record InstalledHint(string App,string Source);
internal static class Inventory
{
    internal static string? Family(string? name)
    {
        if(name==null||name.Length>256)return null;
        foreach(var family in new[]{"ChatGPT","Claude","Codex","Cursor","Windsurf","Copilot","Ollama","LM Studio","Jan","Perplexity","Grok"})
            if(Regex.IsMatch(name,@"\A"+Regex.Escape(family)+@"(?:\s+(?:Desktop|AI|App|[0-9][0-9.]*))?\z",RegexOptions.IgnoreCase))return family;
        return null;
    }
    internal static InstalledHint[] Read(List<SourceHealth> coverage,CancellationToken cancellation)
    {
        var result=new HashSet<InstalledHint>();
        int errors=0,examined=0;
        bool capped=false;
        foreach(var hive in new[]{RegistryHive.CurrentUser,RegistryHive.LocalMachine})
        foreach(var view in new[]{RegistryView.Registry64,RegistryView.Registry32})
        {
            try{
                using var root=RegistryKey.OpenBaseKey(hive,view);
                using var key=root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall",false);
                if(key==null)continue;
                foreach(string sub in key.GetSubKeyNames()){
                    cancellation.ThrowIfCancellationRequested();
                    if(examined++>=8192){capped=true;break;}
                    try{
                        using var app=key.OpenSubKey(sub,false);
                        if(Family(app?.GetValue("DisplayName",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string) is {} family)
                            result.Add(new(family,"uninstall-name-hint"));
                    }catch{errors++;}
                }
            }catch(OperationCanceledException){throw;}
            catch{errors++;}
        }
        coverage.Add(new("installed-registry",capped?"capped":errors>0?"partial":"best-effort-name-hints",result.Count,errors));
        coverage.Add(new("installed-appx","not-migrated",0));
        coverage.Add(new("installed-start-menu","not-migrated",0));
        return result.OrderBy(x=>x.App).ToArray();
    }
}
