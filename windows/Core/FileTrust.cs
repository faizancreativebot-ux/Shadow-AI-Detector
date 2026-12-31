// Read-only Windows native API bridge. No driver, injection, service or trace
// creation. Compiled in Windows CI, not dynamically compiled on the endpoint.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace ShadowAI {
    public sealed class SignatureObservation {
        public string Status { get; set; } = "unavailable";
        public string? Publisher { get; set; }
        public string? Code { get; set; }
    }
    public static class NativeSupport {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint QueryDosDeviceW(string name, [Out] char[] target, int length);
        public static string? VolumePrefix(string drive) {
            if (drive == null || !Regex.IsMatch(drive, @"\A[A-Za-z]:\z")) return null;
            char[] target=new char[32768];
            uint count=QueryDosDeviceW(drive, target, target.Length);
            if(count==0) return null;
            int end=Array.IndexOf(target,'\0');
            if(end<=0) return null;
            string prefix=new string(target,0,end);
            // Reject network mappings, SUBST paths, and ambiguous device types.
            return Regex.IsMatch(prefix,@"\A\\Device\\HarddiskVolume[0-9]+\z",RegexOptions.IgnoreCase)?prefix:null;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInfoNative {
            public uint Size;
            public IntPtr Path, Handle, Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData {
            public uint Size;
            public IntPtr PolicyCallback, ClientData;
            public uint UiChoice, RevocationChecks, UnionChoice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr State, UrlReference;
            public uint ProviderFlags, UiContext;
            public IntPtr SignatureSettings;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderCertPrefix {
            public uint Size;
            public IntPtr Certificate;
        }
        [DllImport("wintrust.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
        [DllImport("wintrust.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider,uint signer,[MarshalAs(UnmanagedType.Bool)]bool counter,uint counterIndex);
        [DllImport("wintrust.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint certIndex);
        private static string? PublisherFromState(IntPtr state) {
            if(state==IntPtr.Zero) return null;
            IntPtr provider=WTHelperProvDataFromStateData(state);
            if(provider==IntPtr.Zero)return null;
            IntPtr signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
            if(signer==IntPtr.Zero)return null;
            IntPtr cert=WTHelperGetProvCertFromChain(signer,0);
            if(cert==IntPtr.Zero)return null;
            ProviderCertPrefix data=(ProviderCertPrefix)Marshal.PtrToStructure(cert,typeof(ProviderCertPrefix));
            if(data.Certificate==IntPtr.Zero)return null;
            using(var x509=new X509Certificate2(data.Certificate)){
                string value=x509.GetNameInfo(X509NameType.SimpleName,false);
                if(String.IsNullOrWhiteSpace(value)||value.Length>128)return null;
                foreach(char c in value)if(Char.IsControl(c))return null;
                return value;
            }
        }
        public static SignatureObservation VerifyFile(string path) {
            var result=new SignatureObservation { Status="unavailable", Publisher=null, Code=null };
            // Caller checks directory ancestry; independently reject remote,
            // reparse-point or oversized files before touching the trust provider.
            try {
                if(path==null||!Regex.IsMatch(path,@"\A[A-Za-z]:\\")||
                   new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed)return result;
                var file=new System.IO.FileInfo(path);
                if(!file.Exists||file.Length>268435456||(file.Attributes&FileAttributes.ReparsePoint)!=0)return result;
                for(var dir=file.Directory;dir!=null;dir=dir.Parent)
                    if((dir.Attributes&FileAttributes.ReparsePoint)!=0)return result;
            } catch {return result;}
            IntPtr text=IntPtr.Zero, native=IntPtr.Zero;
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var data=new TrustData();
            try {
                text=Marshal.StringToHGlobalUni(path);
                var info=new FileInfoNative{Size=(uint)Marshal.SizeOf(typeof(FileInfoNative)),Path=text};
                native=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FileInfoNative)));
                Marshal.StructureToPtr(info,native,false);
                data.Size=(uint)Marshal.SizeOf(typeof(TrustData));
                data.UiChoice=2; // WTD_UI_NONE
                data.RevocationChecks=1; // whole chain
                data.UnionChoice=1; // WTD_CHOICE_FILE
                data.File=native;
                data.StateAction=1; // VERIFY
                data.ProviderFlags=0x1000|0x80|0x2000; // cache only, chain excl root, disable MD2/MD4
                int code=WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                result.Code=unchecked((uint)code).ToString("X8");
                if(code==0) {
                    result.Status="offline-file-trust-valid";
                    try {result.Publisher=PublisherFromState(data.State);} catch {result.Publisher=null;}
                } else if(unchecked((uint)code)==0x800B0100U) {
                    result.Status="no-file-signature-evidence";
                } else {
                    result.Status="offline-trust-not-established";
                }
            } catch {result.Status="unavailable";result.Publisher=null;}
            finally {
                if(data.State!=IntPtr.Zero){
                    data.StateAction=2;
                    try{WinVerifyTrust(new IntPtr(-1),ref action,ref data);}catch{}
                }
                if(native!=IntPtr.Zero)Marshal.FreeHGlobal(native);
                if(text!=IntPtr.Zero)Marshal.FreeHGlobal(text);
            }
            return result;
        }
    }
}
