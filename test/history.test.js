import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {scan,candidate} from '../src/scanner.js';
import {snapshot,diffSnapshots,validateSnapshot,review,readJsonFile} from '../src/history.js';
const cli=fileURLToPath(new URL('../src/cli.js',import.meta.url));
const version='0.3.0';
function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),'shadow-history-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const base=join(root,'base'),head=join(root,'head');mkdirSync(base);mkdirSync(head);
  const put=(dir,name,data)=>writeFileSync(join(dir,name),data);
  return {root,base,head,put};
}
const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
test('snapshot excludes source snippets, timestamps, line numbers and arbitrary metadata',t=>{
  const {base,put}=fixture(t);put(base,'app.js',"import x from 'openai';\nconst secret='PRIVATE';");
  const s=snapshot(scan(base),version);
  assert.deepEqual(s.evidence,[{id:'npm:openai',path:'app.js',signal:'source:import'}]);
  assert.ok(!JSON.stringify(s).includes('PRIVATE'));
  assert.deepEqual(s,snapshot(scan(base),version));
});
test('snapshot diff ignores line movement but detects new and removed evidence',t=>{
  const {base,head,put}=fixture(t);
  put(base,'app.js',"import x from 'openai';\nimport y from 'groq-sdk';");
  put(head,'app.js',"\n\nimport x from 'openai';\nimport y from '@anthropic-ai/sdk';");
  const d=diffSnapshots(snapshot(scan(base),version),snapshot(scan(head),version));
  assert.equal(d.unchanged,1);assert.equal(d.added[0].id,'npm:@anthropic-ai/sdk');assert.equal(d.removed[0].id,'npm:groq-sdk');
});
test('snapshot diff distinguishes changed paths and signals',t=>{
  const {base,head,put}=fixture(t);
  put(base,'package.json','{"dependencies":{"openai":"1"}}');
  put(head,'package.json','{"devDependencies":{"openai":"1"}}');
  put(head,'app.js',"import x from 'openai';");
  const d=diffSnapshots(snapshot(scan(base),version),snapshot(scan(head),version));
  assert.equal(d.added.length,2);assert.equal(d.removed.length,1);
});
test('incomplete scans cannot create snapshots',t=>{
  const {base,put}=fixture(t);put(base,'mcp.json','{broken');
  assert.throws(()=>snapshot(scan(base),version));
  assert.equal(run('snapshot',base).status,2);
});
test('snapshot schema rejects malformed, duplicate and unsafe evidence',()=>{
  const s={schemaVersion:1,type:'shadow-ai-snapshot',complete:true,scannerVersion:version,evidence:[]};
  const f={id:'npm:openai',path:'app.js',signal:'source:import'};
  for(const value of [{...s,complete:false},{...s,scannerVersion:'bad'},{...s,evidence:[f,f]},
    {...s,evidence:[{...f,path:'../outside.js'}]},{...s,evidence:[{...f,signal:'secret\nvalue'}]}])assert.throws(()=>validateSnapshot(value));
  assert.throws(()=>diffSnapshots(s,{...s,scannerVersion:'0.2.0'}));
  assert.deepEqual(validateSnapshot({...s,evidence:[{...f,extra:'private'}]}).evidence,[f]);
});
test('snapshot CLI and strict added-evidence gate',t=>{
  const {root,base,head,put}=fixture(t);
  put(base,'app.py','import openai\n');put(head,'app.py','import openai\nimport anthropic\n');
  for(const [dir,name] of [[base,'old.json'],[head,'new.json']]) {
    const result=run('snapshot',dir);assert.equal(result.status,0,result.stderr);put(root,name,result.stdout);
  }
  const args=['diff',join(root,'old.json'),join(root,'new.json'),'--json'];
  assert.equal(run(...args).status,0);
  const result=run(...args,'--fail-on-added');assert.equal(result.status,1);assert.equal(JSON.parse(result.stdout).counts.added,1);
});
test('PR gate uses trusted approvals rather than the candidate approval copy',t=>{
  const {root,base,head,put}=fixture(t);
  put(base,'app.py','import openai\n');put(head,'app.py','import openai\nimport anthropic\n');
  const approved=candidate(scan(base));put(root,'approved.json',JSON.stringify(approved));
  put(head,'approved.json',JSON.stringify(candidate(scan(head))));
  const r=review(base,head,approved,version);assert.equal(r.status,'unapproved');
  assert.equal(r.approval.unapproved[0].id,'python:anthropic');
  const result=run('pr-check',base,head,'--approved',join(root,'approved.json'),'--json');
  assert.equal(result.status,1);assert.equal(JSON.parse(result.stdout).changes.added.length,1);
});
test('PR gate can reject additions despite approval; matched baseline succeeds',t=>{
  const {root,base,head,put}=fixture(t);
  put(base,'app.py','import openai\n');put(head,'app.py','import openai\nimport anthropic\n');
  put(root,'approved.json',JSON.stringify(candidate(scan(head))));
  const args=['pr-check',base,head,'--approved',join(root,'approved.json'),'--json'];
  assert.equal(run(...args).status,0);assert.equal(run(...args,'--fail-on-added').status,1);
});
test('PR gate incomplete base or candidate takes precedence over policy drift',t=>{
  const {root,base,head,put}=fixture(t);put(base,'mcp.json','{broken');put(head,'app.py','import anthropic\n');
  put(root,'approved.json','{"schemaVersion":1,"approved":[]}');
  const args=['pr-check',base,head,'--approved',join(root,'approved.json'),'--json'];
  const r=run(...args);assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).changes,null);
  put(base,'mcp.json','{}');put(head,'mcp.json','{broken');
  assert.equal(run(...args).status,2);
});
test('bounded data file reads reject symlinks, directories and oversized files',t=>{
  const {root,put}=fixture(t);put(root,'data.json','{"ok":true}');
  assert.deepEqual(readJsonFile(join(root,'data.json'),100),{ok:true});
  assert.throws(()=>readJsonFile(root));assert.throws(()=>readJsonFile(join(root,'data.json'),2));
  try {symlinkSync(join(root,'data.json'),join(root,'link.json'),'file');}
  catch(e){if(process.platform==='win32'&&['EPERM','EACCES','ENOTSUP'].includes(e.code))return;throw e;}
  assert.throws(()=>readJsonFile(join(root,'link.json')));
});
