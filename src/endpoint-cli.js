import {spawnSync} from 'node:child_process';
import {win32} from 'node:path';
import {fileURLToPath} from 'node:url';
export function endpointArgs(args) {
  const result=[],seen=new Set();
  let name;
  while(args.length){
    const arg=args.shift();
    if(seen.has(arg))throw Error('Duplicate endpoint argument');
    seen.add(arg);
    if(arg==='--descendants')result.push('-IncludeDescendants');
    else if(arg==='--events')result.push('-IncludeEvents');
    else if(arg==='--network')result.push('-IncludeNetwork');
    else if(arg==='--fingerprint')result.push('-IncludeFingerprint');
    else if(arg==='--json')continue;
    else if(arg==='--minutes'||arg==='--max-events'){
      const v=args.shift(),max=arg==='--minutes'?60:2000;
      if(!v||!/^\d{1,4}$/.test(v)||Number(v)<1||Number(v)>max)throw Error('Invalid endpoint limit');
      result.push(arg==='--minutes'?'-Minutes':'-MaxEvents',v);
    }else if(arg==='--process'){
      name=args.shift();
      if(!name||! /^[a-zA-Z0-9][a-zA-Z0-9 ._()-]{0,79}\.exe$/i.test(name))throw Error('Exact executable basename required');
      result.push('-ProcessName',name);
    }else throw Error('Unknown endpoint argument');
  }
  return result;
}
export function endpointCommand(args) {
  const flags=endpointArgs(args);
  if(process.platform!=='win32'){console.error('Endpoint inspection is available on Windows only.');return 2;}
  const root=process.env.SystemRoot;
  if(!root||!win32.isAbsolute(root)||root.startsWith('\\\\'))throw Error('Windows system root unavailable');
  const host=win32.join(root,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const script=fileURLToPath(new URL('./endpoint/Inspect.ps1',import.meta.url));
  const result=spawnSync(host,['-NoProfile','-NonInteractive','-File',script,...flags],{encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024,windowsHide:false,shell:false});
  if(result.error||result.status!==0){console.error('Endpoint inspection could not finish. Check PowerShell execution policy and local permissions. No settings were changed.');return 2;}
  // The trusted collector emits a single JSON document. Do not forward
  // arbitrary diagnostics or raw telemetry from an unsuccessful run.
  const report=JSON.parse(result.stdout);
  if(report.schemaVersion!==1||report.type!=='shadow-ai-endpoint'||!Array.isArray(report.coverage))throw Error('Invalid endpoint report');
  console.log(JSON.stringify(report,null,2));
  return report.coverage.some(c=>c.source==='current-user-processes'&&c.status==='unavailable')?2:0;
}
