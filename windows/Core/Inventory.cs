using System.IO;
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
        int packageCount=0,packageErrors=0;bool packageCapped=false;
        try{
            var manager=new Windows.Management.Deployment.PackageManager();
            foreach(var package in manager.FindPackagesForUserWithPackageTypes("",Windows.Management.Deployment.PackageTypes.Main)){
                cancellation.ThrowIfCancellationRequested();
                if(packageCount++>=8192){packageCapped=true;break;}
                try{
                    string? family=package.Id.Name.ToLowerInvariant() switch{
                        "openai.chatgpt" or "openai.chatgpt-desktop"=>"ChatGPT",
                        "anthropic.claude" or "anthropic.claude-desktop" or "anthropicpbc.claude"=>"Claude",
                        "microsoft.copilot"=>"Copilot","openai.codex"=>"Codex",_=>null
                    };
                    if(family!=null)result.Add(new(family,"current-user-appx-name-hint"));
                }catch{packageErrors++;}
            }
            coverage.Add(new("installed-appx",packageCapped?"capped":packageErrors>0?"partial":"best-effort-package-name-hints",result.Count(x=>x.Source=="current-user-appx-name-hint"),packageErrors));
        }catch(OperationCanceledException){throw;}
        catch{coverage.Add(new("installed-appx","unavailable",0));}
        int entries=0,shortcutErrors=0;bool shortcutCapped=false;
        foreach(var kind in new[]{Environment.SpecialFolder.Programs,Environment.SpecialFolder.CommonPrograms}){
            string root=Environment.GetFolderPath(kind);
            if(string.IsNullOrEmpty(root))continue;
            try{
                if(root.Length<3||root[1]!=':'||root[2]!='\\'||new DriveInfo(root[..3]).DriveType!=DriveType.Fixed){shortcutErrors++;continue;}
                bool redirected=false;
                for(var ancestor=new DirectoryInfo(root);ancestor!=null;ancestor=ancestor.Parent)if((ancestor.Attributes&FileAttributes.ReparsePoint)!=0){redirected=true;break;}
                if(redirected){shortcutErrors++;continue;}
            }catch{shortcutErrors++;continue;}
            var pending=new Stack<(string Path,int Depth)>();pending.Push((root,0));
            while(pending.Count>0){
                cancellation.ThrowIfCancellationRequested();
                var (dir,depth)=pending.Pop();
                try{
                    if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)continue;
                    foreach(string path in Directory.EnumerateFileSystemEntries(dir)){
                        cancellation.ThrowIfCancellationRequested();
                        if(entries++>=4096){shortcutCapped=true;break;}
                        var attributes=File.GetAttributes(path);
                        if((attributes&FileAttributes.ReparsePoint)!=0)continue;
                        if((attributes&FileAttributes.Directory)!=0){if(depth<6)pending.Push((path,depth+1));continue;}
                        if(!Path.GetExtension(path).Equals(".lnk",StringComparison.OrdinalIgnoreCase))continue;
                        if(Family(Path.GetFileNameWithoutExtension(path)) is {} family)result.Add(new(family,"start-menu-shortcut-name-hint"));
                    }
                }catch(OperationCanceledException){throw;}
                catch{shortcutErrors++;}
                if(shortcutCapped)break;
            }
            if(shortcutCapped)break;
        }
        coverage.Add(new("installed-start-menu",shortcutCapped?"capped":shortcutErrors>0?"partial":"shortcut-names-only",result.Count(x=>x.Source=="start-menu-shortcut-name-hint"),shortcutErrors));
        return result.OrderBy(x=>x.App).ToArray();
    }
}
