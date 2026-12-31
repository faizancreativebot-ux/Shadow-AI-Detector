using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using System.Net;
using System.Buffers.Binary;

namespace ShadowAI.Core;
internal static class Native
{
    [DllImport("kernel32.dll",SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern SafeProcessHandle OpenProcess(uint access,bool inherit,int pid);
    [DllImport("advapi32.dll",SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool OpenProcessToken(SafeProcessHandle process,uint access,out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll",SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool GetProcessTimes(SafeProcessHandle process,out long creation,out long exit,out long kernel,out long user);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool QueryFullProcessImageName(SafeProcessHandle process,int flags,StringBuilder image,ref int size);
    [DllImport("kernel32.dll",SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool ProcessIdToSessionId(int pid,out uint session);
    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetExtendedTcpTable(IntPtr buffer,ref int size,bool sort,int family,int tableClass,uint reserved);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint QueryDosDevice(string name,StringBuilder target,int length);

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct ProcessEntry
    {
        public uint Size,Usage,Pid;
        public UIntPtr Heap;
        public uint Module,Threads,Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Exe;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",EntryPoint="Process32FirstW",SetLastError=true,CharSet=CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool ProcessFirst(SafeFileHandle snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",EntryPoint="Process32NextW",SetLastError=true,CharSet=CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool ProcessNext(SafeFileHandle snapshot,ref ProcessEntry entry);
    internal sealed record ProcessHint(int Pid,int Parent,string Exe);
    internal static ProcessHint[] ProcessHints()
    {
        using var handle=CreateToolhelp32Snapshot(2,0);
        if(handle.IsInvalid)throw new InvalidOperationException("Process snapshot unavailable");
        var row=new ProcessEntry{Size=(uint)Marshal.SizeOf<ProcessEntry>(),Exe=""};
        if(!ProcessFirst(handle,ref row))throw new InvalidOperationException("Process enumeration unavailable");
        var list=new List<ProcessHint>();
        do {
            if(list.Count>=32768)throw new InvalidOperationException("Process enumeration cap reached");
            if(row.Pid<=int.MaxValue&&row.Parent<=int.MaxValue)list.Add(new((int)row.Pid,(int)row.Parent,row.Exe));
        }while(ProcessNext(handle,ref row));
        if(Marshal.GetLastWin32Error()!=18)throw new InvalidOperationException("Incomplete process enumeration");
        return list.ToArray();
    }
    internal sealed record Identity(int Pid,string Path,DateTimeOffset Started);
    internal static Identity? Inspect(int pid,SecurityIdentifier owner,uint session)
    {
        if(!ProcessIdToSessionId(pid,out uint s)||s!=session)return null;
        using var process=OpenProcess(0x1000,false,pid);
        if(process.IsInvalid||!OpenProcessToken(process,8,out var token))return null;
        using(token)
        using(var identity=new WindowsIdentity(token.DangerousGetHandle()))
        {
            if(identity.User is not {} processOwner||!owner.Equals(processOwner))return null;
            if(!GetProcessTimes(process,out long creation,out long exit,out _,out _)||exit!=0)return null;
            var path=new StringBuilder(32768);int length=path.Capacity;
            if(!QueryFullProcessImageName(process,0,path,ref length))return null;
            return new(pid,path.ToString(),new DateTimeOffset(DateTime.FromFileTimeUtc(creation)));
        }
    }
    internal static uint Session()
    {
        if(!ProcessIdToSessionId(Environment.ProcessId,out var s))throw new InvalidOperationException("Session unavailable");
        return s;
    }
    internal static string? DeviceAlias(string path)
    {
        if(path.Length<3||path[1]!=':'||path[2]!='\\')return null;
        var buffer=new StringBuilder(32768);
        if(QueryDosDevice(path[..2],buffer,buffer.Capacity)==0)return null;
        var prefix=buffer.ToString().Split('\0')[0];
        if(!System.Text.RegularExpressions.Regex.IsMatch(prefix,@"\A\\Device\\HarddiskVolume[0-9]+\z",System.Text.RegularExpressions.RegexOptions.IgnoreCase))return null;
        return prefix+path[2..];
    }
    internal sealed record SocketRow(int Pid,IPAddress Remote,int Port,string Protocol,IPAddress Local,int LocalPort);
    internal static SocketRow[] Tcp(int family)
    {
        int size=0;
        uint status=GetExtendedTcpTable(IntPtr.Zero,ref size,false,family,5,0);
        if(status!=122||size<4||size>16*1024*1024)throw new InvalidOperationException("TCP table unavailable or exceeds bound");
        for(int retry=0;retry<3;retry++)
        {
            if(size<4||size>16*1024*1024)throw new InvalidOperationException("TCP table exceeds bound");
            int allocated=size;
            IntPtr ptr=Marshal.AllocHGlobal(allocated);
            try
            {
                status=GetExtendedTcpTable(ptr,ref size,false,family,5,0);
                if(status==122)continue;
                if(status!=0||size<4||size>allocated)throw new InvalidOperationException("TCP table unavailable");
                byte[] buffer=new byte[size];Marshal.Copy(ptr,buffer,0,size);
                return ParseTcp(buffer,family);
            }
            finally{Marshal.FreeHGlobal(ptr);}
        }
        throw new InvalidOperationException("TCP table changing");
    }
    internal static SocketRow[] ParseTcp(byte[] buffer,int family)
    {
        int stride=family==2?24:family==23?56:throw new ArgumentException("Unsupported family");
        if(buffer.Length<4)throw new InvalidDataException("Truncated table");
        int count=BinaryPrimitives.ReadInt32LittleEndian(buffer);
        if(count<0||count>(buffer.Length-4)/stride)throw new InvalidDataException("Invalid table count");
        var rows=new List<SocketRow>();
        for(int i=0;i<count;i++)
        {
            var row=buffer.AsSpan(4+i*stride,stride);
            int state=BinaryPrimitives.ReadInt32LittleEndian(row[(family==2?0:48)..]);
            if(state!=5)continue;
            int pid=BinaryPrimitives.ReadInt32LittleEndian(row[(family==2?20:52)..]);
            var address=family==2?new IPAddress(row.Slice(12,4)):new IPAddress(row.Slice(24,16),BinaryPrimitives.ReadUInt32LittleEndian(row[40..]));
            int port=BinaryPrimitives.ReadUInt16BigEndian(row[(family==2?16:44)..]);
            var local=family==2?new IPAddress(row.Slice(4,4)):new IPAddress(row.Slice(0,16),BinaryPrimitives.ReadUInt32LittleEndian(row[16..]));
            int localPort=BinaryPrimitives.ReadUInt16BigEndian(row[(family==2?8:20)..]);
            rows.Add(new(pid,address,port,family==2?"tcp4":"tcp6",local,localPort));
        }
        return rows.ToArray();
    }
}
