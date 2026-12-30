import { constants, lstatSync, realpathSync, opendirSync, openSync, fstatSync, readSync, closeSync } from 'node:fs';
import { resolve, relative, sep, extname, basename, isAbsolute } from 'node:path';
import { createHash } from 'node:crypto';
import { npm, python, normalizePython, pythonImport, npmImport, endpoints, models } from './catalog.js';

export const limits = Object.freeze({maxEntries:25000,maxDepth:40,maxFileBytes:1024*1024,maxTotalBytes:64*1024*1024,maxFindings:20000});
const ignored = new Set(['.git','node_modules','.venv','venv','__pycache__','.cache','.next','.turbo','dist','build','coverage','vendor','target','.tox','.pytest_cache']);
const configNames=new Set(['mcp.json','.mcp.json','claude_desktop_config.json']);
const jsExt=new Set(['.js','.jsx','.mjs','.cjs','.ts','.tsx','.mts','.cts']);
const object = v => v!==null && typeof v==='object' && !Array.isArray(v);
const slash = p => p.split(sep).join('/');
const sortText=(a,b)=>a<b?-1:a>b?1:0;
const context = p => /(^|\/)(tests?|__tests__|examples?|fixtures?|samples?)(\/|$)|\.(test|spec)\.[^.]+$/i.test(p)?'test-or-example':'other';
const excludedName=name=>/^(?:\.env(?:\.|$)|(?:credentials?|secrets?|tokens?)(?:[._-]|$))/i.test(name);
const inside=(root,path)=>{const r=relative(root,path);return r!=='' && !isAbsolute(r) && r!=='..' && !r.startsWith('..'+sep);};
function typeOfFile(name) {
  const n=name.toLowerCase(), ext=extname(n);
  if(excludedName(n)) return null;
  if(n==='package.json') return 'npm';
  if(/^requirements(?:[-_.][a-z0-9_-]+)*\.txt$/.test(n)) return 'requirements';
  if(configNames.has(n)) return 'mcp';
  if(jsExt.has(ext)) return 'js';
  if(ext==='.py') return 'py';
  return null;
}
function readBounded(path,root,max) {
  // The scanner is intended for a quiescent, trusted checkout. Never execute it.
  const before=lstatSync(path);
  if(!before.isFile() || before.isSymbolicLink() || !inside(root,realpathSync(path))) throw Error('unsafe-file');
  if(before.size>max) throw Error('file-limit');
  const flags=constants.O_RDONLY | (process.platform==='win32'?0:(constants.O_NOFOLLOW??0)) |
    (process.platform==='win32'?0:(constants.O_NONBLOCK??0));
  const fd=openSync(path,flags);
  try {
    const info=fstatSync(fd);
    if(!info.isFile() || info.dev!==before.dev || info.ino!==before.ino) throw Error('file-changed');
    if(info.size>max) throw Error('file-limit');
    const buf=Buffer.alloc(max+1);
    let n=0;
    while(n<buf.length) {
      const got=readSync(fd,buf,n,buf.length-n,null);
      if(got===0) break;
      n+=got;
    }
    if(n>max) throw Error('file-limit');
    if(buf.subarray(0,n).includes(0)) throw Error('binary-file');
    const text=new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,n));
    return {text,bytes:n};
  } finally { closeSync(fd); }
}
function detect(type,text,emit) {
  if(type==='npm') {
    const manifest=JSON.parse(text);
    if(!object(manifest)) throw Error('invalid-json-shape');
    for(const field of ['dependencies','devDependencies','peerDependencies','optionalDependencies']) {
      if(!Object.hasOwn(manifest,field)) continue;
      if(!object(manifest[field])) throw Error('invalid-json-shape');
      for(const name of Object.keys(manifest[field])) if(npm.has(name)) emit(npm.get(name),'manifest:'+field,null);
    }
    return;
  }
  if(type==='mcp') {
    const config=JSON.parse(text);
    if(!object(config)) throw Error('invalid-json-shape');
    for(const field of ['mcpServers','servers']) {
      if(!Object.hasOwn(config,field)) continue;
      if(!object(config[field])) throw Error('invalid-json-shape');
      for(const name of Object.keys(config[field])) {
        // Do not reproduce arbitrary server names, commands, arguments, URLs or env.
        const digest=createHash('sha256').update(name).digest('hex');
        emit({id:'mcp-server:'+digest,kind:'mcp-server-config',family:'mcp'},'config:'+field,null);
      }
    }
    return;
  }
  for(const [i,line] of text.split(/\r?\n/).entries()) {
    const number=i+1;
    if(type==='requirements') {
      const match=/^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?=\s*(?:\[|[<>=!~@;#]|$))/.exec(line);
      const asset=match&&python.get(normalizePython(match[1]));
      if(asset) emit(asset,'manifest:requirements',number);
      continue;
    }
    if(type==='js') {
      // Heuristic, single-line imports. No code execution or full AST parsing.
      if(/^\s*(?:\/\/|\/\*|\*)/.test(line)) continue;
      const pattern=/(?:\bfrom\s*|\bimport\s*(?:\(\s*)?|\brequire\s*\(\s*)["']([^"' \t\r\n]{1,200})["']/g;
      for(const match of line.matchAll(pattern)) {
        const asset=npmImport(match[1]);if(asset) emit(asset,'source:import',number);
      }
    }
    if(type==='py') {
      if(/^\s*#/.test(line)) continue;
      const from=/^\s*from\s+([A-Za-z_][\w.]*)\s+import\b/.exec(line);
      if(from) {const asset=pythonImport(from[1]);if(asset) emit(asset,'source:import',number);}
      const imp=/^\s*import\s+([^#;]+)/.exec(line);
      if(imp) for(const part of imp[1].split(',')) {
        const m=/^\s*([A-Za-z_][\w.]*)/.exec(part);
        const asset=m&&pythonImport(m[1]);if(asset) emit(asset,'source:import',number);
      }
    }
    for(const {pattern,...asset} of endpoints) if(pattern.test(line)) emit(asset,'source:endpoint',number);
    for(const {pattern,...asset} of models) if(pattern.test(line)) emit(asset,'source:model',number);
  }
}

export function scan(rootInput='.') {
  const requested=resolve(rootInput);
  const initial=lstatSync(requested);
  if(!initial.isDirectory()||initial.isSymbolicLink()) throw Error('Scan root must be a real directory');
  const root=realpathSync(requested), findings=[], warnings=[], seen=new Set();
  const coverage={entries:0,files:0,bytes:0,excluded:0,ignoredDirectories:0,skippedLinks:0,complete:true};
  let stopped=false;
  function warn(code,path) {
    coverage.complete=false;
    if(warnings.length<1000) warnings.push({code,path});
  }
  function stop(code,path) {warn(code,path);stopped=true;}
  function walk(dir,depth) {
    if(stopped) return;
    const dirPath=slash(relative(root,dir))||'.';
    if(depth>limits.maxDepth) {warn('depth-limit',dirPath);return;}
    let handle,entries=[];
    try {
      const st=lstatSync(dir);
      if(!st.isDirectory()||st.isSymbolicLink()||(dir!==root&&!inside(root,realpathSync(dir)))) {warn('unsafe-directory',dirPath);return;}
      handle=opendirSync(dir);
      for(let entry;(entry=handle.readSync())!==null;) {
        if(coverage.entries>=limits.maxEntries) {stop('entry-limit',dirPath);return;}
        coverage.entries++;
        entries.push(entry);
      }
    } catch {warn('directory-unreadable',dirPath);return;}
    finally {if(handle) handle.closeSync();}
    entries.sort((a,b)=>sortText(a.name,b.name));
    for(const entry of entries) {
      if(stopped) return;
      const path=resolve(dir,entry.name), rel=slash(relative(root,path));
      if(entry.isSymbolicLink()) {coverage.skippedLinks++;continue;}
      if(entry.isDirectory()) {
        if(ignored.has(entry.name.toLowerCase())||excludedName(entry.name)) coverage.ignoredDirectories++;
        else walk(path,depth+1);
        continue;
      }
      if(!entry.isFile()) {coverage.excluded++;continue;}
      const type=typeOfFile(basename(path));
      if(!type) {coverage.excluded++;continue;}
      const remaining=limits.maxTotalBytes-coverage.bytes;
      if(remaining<=0) {stop('total-byte-limit',rel);return;}
      let data;
      try {data=readBounded(path,root,Math.min(remaining,limits.maxFileBytes));}
      catch {warn('eligible-file-not-read',rel);continue;}
      coverage.files++;coverage.bytes+=data.bytes;
      try {
        detect(type,data.text,(asset,signal,line)=>{
          const key=JSON.stringify([asset.id,rel,signal]);
          if(stopped||seen.has(key)) return;
          if(findings.length>=limits.maxFindings) {stop('finding-limit',rel);return;}
          seen.add(key);
          findings.push({...asset,path:rel,signal,line,context:context(rel)});
        });
      } catch {warn('eligible-file-not-parsed',rel);}
    }
  }
  walk(root,0);
  findings.sort((a,b)=>sortText(a.id,b.id)||sortText(a.path,b.path)||sortText(a.signal,b.signal));
  warnings.sort((a,b)=>sortText(a.path,b.path)||sortText(a.code,b.code));
  return {schemaVersion:1,findings,coverage,warnings};
}

const approvalKey=f=>JSON.stringify([f.id,f.path]);
export function candidate(report) {
  if(!report.coverage.complete) throw Error('Cannot create candidate from incomplete scan');
  const unique=new Map(report.findings.map(f=>[approvalKey(f),{id:f.id,path:f.path}]));
  return {schemaVersion:1,approved:[...unique.values()]};
}
export function compare(report,policy) {
  if(!object(policy)||policy.schemaVersion!==1||!Array.isArray(policy.approved)||policy.approved.length>limits.maxFindings) throw Error('Invalid approval inventory');
  const keys=new Set();
  for(const item of policy.approved) {
    if(!object(item)||typeof item.id!=='string'||! /^(?:npm|python|endpoint|model|mcp-server):[a-zA-Z0-9@/._-]{1,200}$/.test(item.id)||
      typeof item.path!=='string'||item.path.length>4096||item.path.includes('\\')||/[\x00-\x1f\x7f]/.test(item.path)||
      item.path.split('/').some(s=>!s||s==='.'||s==='..')||/^[A-Za-z]:/.test(item.path)) throw Error('Invalid approval entry');
    const key=approvalKey(item);if(keys.has(key)) throw Error('Duplicate approval entry');keys.add(key);
  }
  const actual=new Set(report.findings.map(approvalKey));
  const unapproved=report.findings.filter(f=>!keys.has(approvalKey(f)));
  const stale=policy.approved.filter(f=>!actual.has(approvalKey(f))).map(f=>({id:f.id,path:f.path}));
  return {status:report.coverage.complete?(unapproved.length?'unapproved':'matched'):'incomplete',unapproved,stale};
}
