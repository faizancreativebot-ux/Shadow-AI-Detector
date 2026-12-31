// Minimal, opt-in summary storage using Windows' system SQLite.
// No raw events, app names, paths, IPs, hashes or secrets enter this database.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;

namespace ShadowAI {
    public sealed class SnapshotSummary {
        public string time {get;set;} = "";
        public int apps {get;set;}
        public int processes {get;set;}
        public int events {get;set;}
        public int connections {get;set;}
        public int alerts {get;set;}
    }
    public static class HistoryStore {
        const int OK=0, ROW=100, DONE=101;
        const int ApplicationId=0x53414931;
        const string TableSql="CREATE TABLE IF NOT EXISTS snapshot_summary(id INTEGER PRIMARY KEY, utc_seconds INTEGER NOT NULL, apps INTEGER NOT NULL, processes INTEGER NOT NULL, events INTEGER NOT NULL, connections INTEGER NOT NULL, alerts INTEGER NOT NULL)";
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_open_v2(byte[] name,out IntPtr db,int flags,IntPtr vfs);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_close(IntPtr db);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_exec(IntPtr db,byte[] sql,IntPtr callback,IntPtr arg,out IntPtr error);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void sqlite3_free(IntPtr ptr);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_prepare_v2(IntPtr db,byte[] sql,int length,out IntPtr stmt,IntPtr tail);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_bind_int64(IntPtr stmt,int index,long value);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_step(IntPtr stmt);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern long sqlite3_column_int64(IntPtr stmt,int index);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_finalize(IntPtr stmt);
        [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_libversion_number();
        static byte[] Utf8(string value){return Encoding.UTF8.GetBytes(value+"\0");}
        static void Check(int code){if(code!=OK)throw new InvalidOperationException("SQLite summary storage unavailable ("+code+")");}
        static void Exec(IntPtr db,string sql){
            IntPtr error=IntPtr.Zero;
            try{Check(sqlite3_exec(db,Utf8(sql),IntPtr.Zero,IntPtr.Zero,out error));}
            finally{if(error!=IntPtr.Zero)sqlite3_free(error);}
        }
        static IntPtr Prepare(IntPtr db,string sql){
            IntPtr stmt=IntPtr.Zero;
            var bytes=Utf8(sql);
            int code=sqlite3_prepare_v2(db,bytes,bytes.Length,out stmt,IntPtr.Zero);
            if(code!=OK){if(stmt!=IntPtr.Zero)sqlite3_finalize(stmt);Check(code);}
            return stmt;
        }
        static void Execute(IntPtr db,string sql,params long[] values){
            IntPtr stmt=Prepare(db,sql);
            try{
                for(int j=0;j<values.Length;j++)Check(sqlite3_bind_int64(stmt,j+1,values[j]));
                if(sqlite3_step(stmt)!=DONE)throw new InvalidOperationException("SQLite summary write failed");
            }finally{sqlite3_finalize(stmt);}
        }
        static long Scalar(IntPtr db,string sql){
            IntPtr stmt=Prepare(db,sql);
            try{if(sqlite3_step(stmt)!=ROW)throw new InvalidOperationException("SQLite summary schema unavailable");return sqlite3_column_int64(stmt,0);}
            finally{sqlite3_finalize(stmt);}
        }
        static string CheckPath(string path,bool create){
            if(String.IsNullOrWhiteSpace(path)||path.Length>1024||path.Length<4||
               !Char.IsLetter(path[0])||path[1]!=':'||path[2]!='\\')throw new InvalidOperationException("Local fixed path required");
            path=Path.GetFullPath(path);
            if(new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed)throw new InvalidOperationException("Local fixed drive required");
            if(!String.Equals(Path.GetExtension(path),".sqlite",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Invalid summary extension");
            var parent=new DirectoryInfo(Path.GetDirectoryName(path)??throw new InvalidOperationException("Parent path required"));
            // Reject redirected ancestors before creating an application directory.
            for(var dir=parent;dir!=null;dir=dir.Parent)
                if(dir.Exists&&(dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("Redirected storage path");
            if(create&&!parent.Exists)parent.Create();
            foreach(string suffix in new[]{"","-journal","-wal","-shm"}){
                var candidate=path+suffix;
                if(Directory.Exists(candidate))throw new InvalidOperationException("Invalid summary storage object");
                if(File.Exists(candidate)){
                    var f=new FileInfo(candidate);
                    if((f.Attributes&FileAttributes.ReparsePoint)!=0||f.Length>8*1024*1024)throw new InvalidOperationException("Unsafe or oversized summary storage");
                }
            }
            return path;
        }
        static IntPtr Open(string input,bool create){
            string path=CheckPath(input,create);
            bool existing=File.Exists(path);
            if(!existing&&!create)return IntPtr.Zero;
            if(sqlite3_libversion_number()<3031000)throw new InvalidOperationException("System SQLite version is too old");
            IntPtr db=IntPtr.Zero;
            int flags=2|0x10000|0x40000|0x01000000; // read/write, fullmutex, private cache, nofollow
            if(create)flags|=4;
            int code=sqlite3_open_v2(Utf8(path),out db,flags,IntPtr.Zero);
            if(code!=OK){if(db!=IntPtr.Zero)sqlite3_close(db);Check(code);}
            try{
                Exec(db,"PRAGMA busy_timeout=1000; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;");
                long id=Scalar(db,"PRAGMA application_id");
                if(existing&&id!=ApplicationId)throw new InvalidOperationException("Not a Shadow AI summary database");
                if(!existing){
                    Exec(db,"PRAGMA application_id=1396787505; PRAGMA user_version=1;");
                    // Verify the stored marker rather than accepting arbitrary DBs.
                    if(Scalar(db,"PRAGMA application_id")!=ApplicationId)throw new InvalidOperationException("Summary database marker failed");
                    Exec(db,TableSql);
                }
                if(Scalar(db,"PRAGMA user_version")!=1)throw new InvalidOperationException("Unsupported summary schema");
                Exec(db,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=2048;");
                return db;
            }catch{sqlite3_close(db);throw;}
        }
        static int Count(long value){
            if(value<0||value>1000000)throw new InvalidOperationException("Invalid summary count");
            return (int)value;
        }
        static SnapshotSummary[] ReadRows(IntPtr db,long now){
            var rows=new List<SnapshotSummary>();
            IntPtr stmt=Prepare(db,"SELECT utc_seconds,apps,processes,events,connections,alerts FROM snapshot_summary WHERE utc_seconds>=? AND utc_seconds<=? ORDER BY id DESC LIMIT 200");
            try{
                Check(sqlite3_bind_int64(stmt,1,now-2592000));Check(sqlite3_bind_int64(stmt,2,now+300));
                int code;
                while((code=sqlite3_step(stmt))==ROW){
                    long time=sqlite3_column_int64(stmt,0);
                    rows.Add(new SnapshotSummary{
                        time=DateTimeOffset.FromUnixTimeSeconds(time).UtcDateTime.ToString("o"),
                        apps=Count(sqlite3_column_int64(stmt,1)),processes=Count(sqlite3_column_int64(stmt,2)),
                        events=Count(sqlite3_column_int64(stmt,3)),connections=Count(sqlite3_column_int64(stmt,4)),
                        alerts=Count(sqlite3_column_int64(stmt,5))
                    });
                }
                if(code!=DONE)throw new InvalidOperationException("SQLite summary read failed");
                return rows.ToArray();
            }finally{sqlite3_finalize(stmt);}
        }
        public static SnapshotSummary[] Add(string path,long utc,int apps,int processes,int events,int connections,int alerts){
            Count(apps);Count(processes);Count(events);Count(connections);Count(alerts);
            long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if(utc>now+300||utc<now-2592000)throw new InvalidOperationException("Summary time outside retention");
            IntPtr db=Open(path,true);
            try{
                Exec(db,"BEGIN IMMEDIATE");
                try{
                    Execute(db,"INSERT INTO snapshot_summary(utc_seconds,apps,processes,events,connections,alerts) VALUES(?,?,?,?,?,?)",utc,apps,processes,events,connections,alerts);
                    Execute(db,"DELETE FROM snapshot_summary WHERE utc_seconds<? OR utc_seconds>?",now-2592000,now+300);
                    Execute(db,"DELETE FROM snapshot_summary WHERE id NOT IN (SELECT id FROM snapshot_summary ORDER BY id DESC LIMIT 200)");
                    Exec(db,"COMMIT");
                }catch{try{Exec(db,"ROLLBACK");}catch{}throw;}
                return ReadRows(db,now);
            }finally{sqlite3_close(db);}
        }
        public static SnapshotSummary[] Read(string path){
            IntPtr db=Open(path,false);
            if(db==IntPtr.Zero)return new SnapshotSummary[0];
            try{return ReadRows(db,DateTimeOffset.UtcNow.ToUnixTimeSeconds());}finally{sqlite3_close(db);}
        }
        public static void Clear(string path){
            IntPtr db=Open(path,false);
            if(db==IntPtr.Zero)return;
            try{Exec(db,"BEGIN IMMEDIATE; DELETE FROM snapshot_summary; COMMIT;");}
            finally{sqlite3_close(db);}
        }
    }
}
