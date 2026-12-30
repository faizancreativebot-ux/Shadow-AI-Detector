import { constants,lstatSync,openSync,fstatSync,readSync,closeSync } from 'node:fs';
import { limits, compare, scan } from './scanner.js';

export const snapshotBytes=32*1024*1024;
const sort=(a,b)=>a<b?-1:a>b?1:0;
const validId=id=>typeof id==='string'&&/^(?:npm|python|endpoint|model|mcp-server):[a-zA-Z0-9@/._-]{1,200}$/.test(id);
const validPath=path=>typeof path==='string'&&path.length<=4096&&!/[\x00-\x1f\x7f\\]/.test(path)&&!/^[A-Za-z]:/.test(path)&&path.split('/').every(s=>s&&s!=='.'&&s!=='..');
const validSignal=s=>typeof s==='string'&&/^(?:manifest|lock|source|config):[a-zA-Z0-9-]{1,80}$/.test(s);
const validVersion=v=>typeof v==='string'&&/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(v);
const key=f=>JSON.stringify([f.id,f.path,f.signal]);
const order=(a,b)=>sort(key(a),key(b));
// Explicitly selected local data files; bound the actual bytes read, not just stat.
export function readJsonFile(path,max=snapshotBytes) {
  const before=lstatSync(path);
  if(!before.isFile()||before.isSymbolicLink()||before.size>max)throw Error('Invalid data file');
  const fd=openSync(path,constants.O_RDONLY|(process.platform==='win32'?0:(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0)));
  try {
    const st=fstatSync(fd);
    if(!st.isFile()||st.dev!==before.dev||st.ino!==before.ino||st.size>max)throw Error('Invalid data file');
    const buf=Buffer.alloc(Math.min(st.size+1,max+1));let n=0;
    while(n<buf.length) {const count=readSync(fd,buf,n,buf.length-n,null);if(!count)break;n+=count;}
    if(n!==st.size||fstatSync(fd).size!==st.size)throw Error('Data file changed');
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n)));
  } finally {closeSync(fd);}
}
export function validateSnapshot(value) {
  if(!value||value.schemaVersion!==1||value.type!=='shadow-ai-snapshot'||value.complete!==true||
     !validVersion(value.scannerVersion)||!Array.isArray(value.evidence)||value.evidence.length>limits.maxFindings)throw Error('Invalid snapshot');
  const seen=new Set(),evidence=[];
  for(const entry of value.evidence) {
    if(!entry||!validId(entry.id)||!validPath(entry.path)||!validSignal(entry.signal))throw Error('Invalid snapshot evidence');
    const item={id:entry.id,path:entry.path,signal:entry.signal};
    const k=key(item);if(seen.has(k))throw Error('Duplicate snapshot evidence');
    seen.add(k);evidence.push(item);
  }
  evidence.sort(order);
  return {schemaVersion:1,type:'shadow-ai-snapshot',scannerVersion:value.scannerVersion,complete:true,evidence};
}
export function snapshot(report,version) {
  if(report.coverage.complete!==true)throw Error('Cannot snapshot incomplete scan');
  const result=validateSnapshot({schemaVersion:1,type:'shadow-ai-snapshot',scannerVersion:version,complete:true,evidence:report.findings.map(({id,path,signal})=>({id,path,signal}))});
  if(Buffer.byteLength(JSON.stringify(result,null,2))+1>snapshotBytes)throw Error('Snapshot exceeds size limit');
  return result;
}
export function diffSnapshots(before,after) {
  const a=validateSnapshot(before),b=validateSnapshot(after);
  if(a.scannerVersion!==b.scannerVersion)throw Error('Snapshot versions differ; rescan both with the same scanner');
  const old=new Set(a.evidence.map(key)),next=new Set(b.evidence.map(key));
  const added=b.evidence.filter(f=>!old.has(key(f))),removed=a.evidence.filter(f=>!next.has(key(f)));
  return {schemaVersion:1,type:'shadow-ai-diff',scannerVersion:a.scannerVersion,
    added,removed,unchanged:b.evidence.length-added.length,
    counts:{before:a.evidence.length,after:b.evidence.length,added:added.length,removed:removed.length}};
}
export function review(baseDir,candidateDir,policy,version) {
  const base=scan(baseDir),candidate=scan(candidateDir);
  // Approval comparison uses only a separately supplied trusted inventory.
  const approval=compare(candidate,policy);
  const coverage={base:base.coverage,candidate:candidate.coverage};
  const warnings={base:base.warnings,candidate:candidate.warnings};
  const complete=base.coverage.complete&&candidate.coverage.complete;
  return {schemaVersion:1,type:'shadow-ai-review',scannerVersion:version,
    status:!complete?'incomplete':approval.unapproved.length?'unapproved':'matched',
    coverage,warnings,approval,findings:candidate.findings,
    changes:complete?diffSnapshots(snapshot(base,version),snapshot(candidate,version)):null};
}
