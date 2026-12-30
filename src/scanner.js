import { constants, lstatSync, realpathSync, opendirSync, openSync, fstatSync, readSync, closeSync } from 'node:fs';
import { resolve, relative, sep, extname, basename, isAbsolute } from 'node:path';
import { createHash } from 'node:crypto';
import { parseJsonc, record, npmSpecifier, lockPackageName, maskJsComments } from './formats.js';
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
function typeOfFile(name,rel) {
  const n=name.toLowerCase(), ext=extname(n);
  if(excludedName(n)) return null;
  if(n==='package.json') return 'npm';
  if(n==='package-lock.json'||n==='npm-shrinkwrap.json') return 'npm-lock';
  if(n==='pipfile.lock') return 'pip-lock';
  if(n==='deno.json'||n==='deno.jsonc') return 'deno';
  if(n==='opencode.json'||n==='opencode.jsonc') return 'opencode';
  if(/(^|\/)\.gemini\/settings\.json$/i.test(rel)) return 'gemini';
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
function npmFields(manifest,emit,prefix='manifest:') {
  for(const field of ['dependencies','devDependencies','peerDependencies','optionalDependencies']) {
    if(!Object.hasOwn(manifest,field))continue;
    const deps=record(manifest[field]);
    for(const [name,value] of Object.entries(deps)) {
      if(npm.has(name))emit(npm.get(name),prefix+field,null);
      const alias=npmSpecifier(value);
      if(alias&&npm.has(alias))emit(npm.get(alias),prefix+'npm-alias',null);
    }
  }
}
function mcpEntries(map,signal,emit) {
  for(const [name,config] of Object.entries(record(map))) {
    // String-valued entries are not server definitions. Malformed structured
    // entries invalidate coverage rather than reporting an empty inventory.
    record(config);
    const digest=createHash('sha256').update(name).digest('hex');
    emit({id:'mcp-server:'+digest,kind:'mcp-server-config',family:'mcp'},signal,null);
  }
}
function denoImports(map,emit) {
  for(const value of Object.values(record(map))) {
    if(typeof value!=='string')throw Error('invalid-import-map');
    const asset=npm.get(npmSpecifier(value));
    if(asset)emit(asset,'config:deno-imports',null);
  }
}
function detect(type,text,emit) {
  if(type==='npm') {npmFields(record(JSON.parse(text)),emit);return;}
  if(type==='npm-lock') {
    const lock=record(JSON.parse(text));
    if(![2,3].includes(lock.lockfileVersion))throw Error('unsupported-lockfile');
    for(const [path,info] of Object.entries(record(lock.packages))) {
      record(info);
      const installed=lockPackageName(path);
      if(!installed)continue;
      const actual=typeof info.name==='string'?info.name:installed;
      const asset=npm.get(actual);
      if(asset)emit(asset,'lock:resolved-npm',null);
    }
    return;
  }
  if(type==='pip-lock') {
    const lock=record(JSON.parse(text));
    if(!Object.hasOwn(lock,'default')&&!Object.hasOwn(lock,'develop'))throw Error('invalid-pipfile-lock');
    for(const field of ['default','develop']) {
      if(!Object.hasOwn(lock,field))continue;
      for(const [name,value] of Object.entries(record(lock[field]))) {
        record(value);
        const asset=python.get(normalizePython(name));
        if(asset)emit(asset,'lock:pipfile-'+field,null);
      }
    }
    return;
  }
  if(type==='deno') {
    const config=record(parseJsonc(text));
    if(Object.hasOwn(config,'imports'))denoImports(config.imports,emit);
    if(Object.hasOwn(config,'scopes'))for(const imports of Object.values(record(config.scopes)))denoImports(imports,emit);
    return;
  }
  if(type==='mcp'||type==='gemini'||type==='opencode') {
    const config=record(parseJsonc(text));
    if(type==='opencode') {
      if(Object.hasOwn(config,'mcp')) {
        const mcp=record(config.mcp);
        // Current nested servers map and legacy flat server objects.
        if(Object.hasOwn(mcp,'servers')&&mcp.servers&&typeof mcp.servers==='object'&&!Array.isArray(mcp.servers)&&!Object.hasOwn(mcp.servers,'type'))mcpEntries(mcp.servers,'config:opencode-mcp',emit);
        else for(const [name,definition] of Object.entries(mcp)) {
          if(['timeout','codemode'].includes(name))continue;
          mcpEntries({[name]:definition},'config:opencode-mcp',emit);
        }
      }
    } else for(const field of (type==='gemini'?['mcpServers']:['mcpServers','servers'])) {
      if(Object.hasOwn(config,field))mcpEntries(config[field],'config:'+field,emit);
    }
    return;
  }
  const source=type==='js'?maskJsComments(text):type==='py'?text.replace(/^[ \t]*#[^\r\n]*/gm,m=>' '.repeat(m.length)):text;
  if(type==='js') {
    // Supports multiline whitespace between a keyword and literal module name.
    // Strings, regexes, template expressions and language semantics are not parsed.
    const pattern=/(?:\bfrom\s*|\bimport\s*(?:\(\s*)?|\brequire\s*\(\s*)["']([^"' \t\r\n]{1,200})["']/g;
    let pos=0,line=1;
    for(const match of source.matchAll(pattern)) {
      for(;pos<match.index;pos++)if(source[pos]==='\n')line++;
      const asset=npm.get(npmSpecifier(match[1]))??npmImport(match[1]);
      if(asset)emit(asset,'source:import',line);
    }
  }
  for(const [i,line] of source.split(/\r?\n/).entries()) {
    const number=i+1;
    if(type==='requirements') {
      const match=/^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?=\s*(?:\[|[<>=!~@;#]|$))/.exec(line);
      const asset=match&&python.get(normalizePython(match[1]));
      if(asset)emit(asset,'manifest:requirements',number);
      continue;
    }
    if(type==='py') {
      if(/^\s*#/.test(line))continue;
      const from=/^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+(.+)/.exec(line);
      if(from) {
        const asset=pythonImport(from[1]);if(asset)emit(asset,'source:import',number);
        // Namespace packages such as "from google import genai".
        for(const part of from[2].replace(/^\s*\(/,'').split(',')) {
          const m=/^\s*([A-Za-z_][\w]*)/.exec(part);
          if(m){const nested=pythonImport(from[1]+'.'+m[1]);if(nested)emit(nested,'source:import',number);}
        }
      }
      const imp=/^\s*import\s+([^#;]+)/.exec(line);
      if(imp)for(const part of imp[1].split(',')) {
        const m=/^\s*([A-Za-z_][\w.]*)/.exec(part);
        const asset=m&&pythonImport(m[1]);if(asset)emit(asset,'source:import',number);
      }
    }
    for(const {pattern,...asset} of endpoints)if(pattern.test(line))emit(asset,'source:endpoint',number);
  }
  if(type==='js'||type==='py') {
    for(const {pattern,...asset} of models) {
      const match=pattern.exec(source);
      if(match)emit(asset,'source:model',1+(source.slice(0,match.index).match(/\n/g)??[]).length);
    }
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
      const type=typeOfFile(basename(path),rel);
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
