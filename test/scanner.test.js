import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,mkdirSync,rmSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {scan,candidate,compare,limits} from '../src/scanner.js';
const cli=fileURLToPath(new URL('../src/cli.js',import.meta.url));
function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),'shadow-ai-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const put=(path,data)=>{const file=join(root,path);mkdirSync(dirname(file),{recursive:true});writeFileSync(file,data);};
  return {root,put};
}
const ids=r=>r.findings.map(f=>f.id);
const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
test('structured npm fields, exact names and no arbitrary values',t=>{
  const {root,put}=fixture(t);
  put('package.json',JSON.stringify({name:'openai',dependencies:{openai:'private-version-SECRET','fake-openai':'1'},devDependencies:{'@modelcontextprotocol/sdk':'1'}}));
  const r=scan(root);
  assert.deepEqual(ids(r),['npm:@modelcontextprotocol/sdk','npm:openai']);
  assert.ok(!JSON.stringify(r).includes('private-version-SECRET'));
  assert.equal(r.coverage.complete,true);
});
test('JS and TS imports, provider endpoints, known model references',t=>{
  const {root,put}=fixture(t);
  put('app.ts',"import OpenAI from 'openai';\nconst sdk = require('@anthropic-ai/sdk');\nconst u='https://api.openai.com/v1?key=DO-NOT-REPORT';\nconst x={model:'gpt-4o'};\nconst other='https://api.openai.com.example.org';\n");
  const r=scan(root);
  assert.deepEqual(ids(r),['endpoint:api.openai.com','model:gpt-4o','npm:@anthropic-ai/sdk','npm:openai']);
  assert.equal(r.findings.find(f=>f.id==='model:gpt-4o').line,4);
  assert.ok(!JSON.stringify(r).includes('DO-NOT-REPORT'));
});
test('endpoint lookalikes are not matched',t=>{
  const {root,put}=fixture(t);
  put('a.js',"const x='https://api.openai.com.evil.test';\nconst y='https://api.openai.com@evil.test';\nconst z='https://api.openai.com:password@evil.test';");
  assert.deepEqual(ids(scan(root)),[]);
});
test('Python requirements and imports',t=>{
  const {root,put}=fixture(t);
  put('requirements-dev.txt','OpenAI>=1\nlangchain_openai[extra]==2\nnot-openai==1\n');
  put('app.py','from google import genai\nfrom google.genai import Client\nimport anthropic, langgraph\nfrom agents import Agent\n');
  assert.deepEqual(ids(scan(root)),['python:anthropic','python:google-genai','python:langchain-openai','python:langgraph','python:openai','python:openai-agents']);
});
test('MCP configuration evidence never contains raw config secrets or names',t=>{
  const {root,put}=fixture(t);
  put('.cursor/mcp.json',JSON.stringify({mcpServers:{'private-server-name':{command:'do-not-execute',env:{KEY:'secret-value'},url:'https://private.test'}}}));
  const r=scan(root),serialized=JSON.stringify(r);
  assert.equal(r.findings.length,1);assert.match(r.findings[0].id,/^mcp-server:[a-f0-9]{64}$/);
  for(const forbidden of ['private-server-name','do-not-execute','secret-value','private.test']) assert.ok(!serialized.includes(forbidden));
});
test('ignore vendor, dependencies, env and credential files',t=>{
  const {root,put}=fixture(t);
  for(const p of ['node_modules/p/a.js','.git/a.js','.venv/a.py','dist/a.js','.env','credentials.js','secrets/a.js']) put(p,"import x from 'openai';");
  assert.deepEqual(ids(scan(root)),[]);
});
test('symlinks are not followed',t=>{
  const {root,put}=fixture(t);const outside=fixture(t);
  outside.put('external.js',"import x from 'openai';");put('clean.js','const x=1;');
  try {symlinkSync(join(outside.root,'external.js'),join(root,'link.js'),'file');} catch(e) {
    if(process.platform==='win32'&&['EPERM','EACCES','ENOTSUP'].includes(e.code)) {t.skip('Windows symlink privilege unavailable');return;} throw e;
  }
  const r=scan(root);assert.equal(r.findings.length,0);assert.equal(r.coverage.skippedLinks,1);
});
test('malformed manifest marks coverage incomplete and prevents baseline',t=>{
  const {root,put}=fixture(t);put('package.json','{broken');
  const r=scan(root);assert.equal(r.coverage.complete,false);assert.throws(()=>candidate(r));
  assert.equal(run('scan',root,'--json').status,2);
});
test('oversized eligible file fails completeness',t=>{
  const {root,put}=fixture(t);put('big.js',Buffer.alloc(limits.maxFileBytes+1,65));
  assert.equal(scan(root).coverage.complete,false);
});
test('stable output, deduplicated evidence and example context',t=>{
  const {root,put}=fixture(t);
  put('examples/demo.js',"import a from 'openai';\nimport b from 'openai';");
  const a=scan(root);assert.deepEqual(a,scan(root));assert.equal(a.findings.length,1);assert.equal(a.findings[0].context,'test-or-example');
});
test('approval is specific to integration and repository relative file',t=>{
  const {root,put}=fixture(t);put('app.js',"import x from 'openai';");
  const approved=candidate(scan(root));assert.equal(compare(scan(root),approved).status,'matched');
  put('new.js',"import x from 'openai';");
  const delta=compare(scan(root),approved);
  assert.equal(delta.status,'unapproved');assert.equal(delta.unapproved[0].path,'new.js');
  rmSync(join(root,'app.js'));assert.equal(compare(scan(root),approved).stale.length,1);
});
test('invalid and duplicate approval entries rejected',t=>{
  const {root}=fixture(t),r=scan(root);
  assert.throws(()=>compare(r,{schemaVersion:1,approved:[{id:'npm:openai',path:'../outside.js'}]}));
  const entry={id:'npm:openai',path:'app.js'};
  assert.throws(()=>compare(r,{schemaVersion:1,approved:[entry,entry]}));
  assert.throws(()=>compare(r,null));
});
test('CLI baseline, approval gate, exit codes and JSON format',t=>{
  const {root,put}=fixture(t);
  put('app.js',"import x from 'openai';");
  const base=run('baseline',root);assert.equal(base.status,0,base.stderr);
  put('approved.json',base.stdout);
  const approved=join(root,'approved.json');
  assert.equal(run('scan',root,'--approved',approved,'--fail-on-unapproved','--json').status,0);
  put('new.py','import anthropic');
  const result=run('scan',root,'--approved',approved,'--fail-on-unapproved','--json');
  assert.equal(result.status,1);assert.equal(JSON.parse(result.stdout).approval.unapproved[0].id,'python:anthropic');
  assert.equal(run('scan',root,'--fail-on-unapproved').status,2);
});
test('CLI help and invalid flags',()=>{
  assert.equal(run('--help').status,0);assert.equal(run('scan','--unknown').status,2);
});

test('npm aliases and lockfile evidence distinguish declarations from resolution',t=>{
  const {root,put}=fixture(t);
  put('package.json',JSON.stringify({dependencies:{alias:'npm:openai@4.0.0'}}));
  put('package-lock.json',JSON.stringify({lockfileVersion:3,packages:{'':{name:'root'},'node_modules/alias':{name:'openai',version:'PRIVATE-VERSION'},'node_modules/other/node_modules/@anthropic-ai/sdk':{},'node_modules/not-openai':{}}}));
  const r=scan(root);
  assert.deepEqual(ids(r),['npm:@anthropic-ai/sdk','npm:openai','npm:openai']);
  assert.equal(r.findings.find(f=>f.path==='package.json').signal,'manifest:npm-alias');
  assert.equal(r.findings.find(f=>f.path==='package-lock.json').signal,'lock:resolved-npm');
  assert.ok(!JSON.stringify(r).includes('PRIVATE-VERSION'));
});
test('unsupported and malformed lockfiles mark coverage incomplete',t=>{
  const {root,put}=fixture(t);
  for(const value of [{lockfileVersion:9,dependencies:{}},{lockfileVersion:3,packages:[]},{lockfileVersion:3,packages:{'node_modules/openai':null}}]){
    put('npm-shrinkwrap.json',JSON.stringify(value));assert.equal(scan(root).coverage.complete,false);
  }
});
test('Pipfile.lock normalized names and dependency groups',t=>{
  const {root,put}=fixture(t);
  put('Pipfile.lock',JSON.stringify({default:{OpenAI:{version:'==1'},'langchain_openai':{}},develop:{anthropic:{},other:{}}}));
  const r=scan(root);assert.deepEqual(ids(r),['python:anthropic','python:langchain-openai','python:openai']);
  assert.equal(r.findings[0].signal,'lock:pipfile-develop');
});
test('Deno JSONC imports and scoped npm aliases',t=>{
  const {root,put}=fixture(t);
  put('deno.jsonc','{\n// sample\n"imports":{"client":"npm:openai@4","other":"https://example.test//path",},\n"scopes":{"./x":{"ai":"npm:@anthropic-ai/sdk@1/subpath"}}, /* trailing */\n}');
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.deepEqual(ids(r),['npm:@anthropic-ai/sdk','npm:openai']);
});
test('Deno literal npm imports and multiline JS imports',t=>{
  const {root,put}=fixture(t);
  put('app.ts',"import {\n Client\n} from\n 'npm:openai@4';\nconst sdk = require(\n '@anthropic-ai/sdk');\n/* import x from 'groq-sdk'; */\nconst x='https://example.test//not-a-comment';\nconst config={\"model\":\n 'gpt-4.1'};");
  const r=scan(root);assert.deepEqual(ids(r),['model:gpt-4.1','npm:@anthropic-ai/sdk','npm:openai']);
  assert.equal(r.findings.find(f=>f.id==='npm:openai').line,3);
});
test('Python namespace imports and additional catalog packages',t=>{
  const {root,put}=fixture(t);
  put('app.py','from google import genai\nimport litellm, instructor\n');
  assert.deepEqual(ids(scan(root)),['python:google-genai','python:instructor','python:litellm']);
});
test('MCP JSONC, project Gemini settings and OpenCode nested/legacy configurations',t=>{
  const {root,put}=fixture(t);
  put('.vscode/mcp.json','{"servers":{"one":{"url":"https://example.test//mcp",},},// ok\n}');
  put('.gemini/settings.json',JSON.stringify({mcpServers:{two:{command:'not-run'}}}));
  put('opencode.jsonc','{"mcp":{"timeout":5000,"servers":{"three":{"type":"remote","url":"https://private.test",},},},}');
  put('nested/opencode.json',JSON.stringify({mcp:{four:{type:'local',command:['not-run']}}}));
  put('settings.json',JSON.stringify({mcpServers:{ignored:{}}}));
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.equal(r.findings.length,4);
  assert.ok(r.findings.every(f=>f.id.startsWith('mcp-server:')));
  assert.ok(!JSON.stringify(r).includes('private.test'));
});
test('JSONC malformed input and invalid MCP server definitions mark incomplete',t=>{
  const {root,put}=fixture(t);
  for(const value of ['{"imports":{,}}','{"imports":{"x":"npm:openai",,}}','{"imports":/*unterminated','{"imports":[]}', '{"imports":{"x":null}}']) {
    put('deno.jsonc',value);assert.equal(scan(root).coverage.complete,false,value);
  }
  put('deno.jsonc','{}');put('mcp.json','{"servers":{"bad":null}}');
  assert.equal(scan(root).coverage.complete,false);
});
test('new locked AI dependency is unapproved against reviewed inventory',t=>{
  const {root,put}=fixture(t);
  put('package-lock.json','{"lockfileVersion":3,"packages":{}}');
  const baseline=candidate(scan(root));
  put('package-lock.json','{"lockfileVersion":3,"packages":{"node_modules/openai":{}}}');
  const result=compare(scan(root),baseline);
  assert.equal(result.status,'unapproved');assert.equal(result.unapproved[0].signal,'lock:resolved-npm');
});

test('full line Python comments do not generate model or endpoint evidence',t=>{
  const {root,put}=fixture(t);
  put('app.py',"# model = 'gpt-4o'\n# https://api.openai.com\nimport anthropic\n");
  assert.deepEqual(ids(scan(root)),['python:anthropic']);
});

test('legacy npm v1 nested resolved package inventory',t=>{
  const {root,put}=fixture(t);
  put('package-lock.json',JSON.stringify({lockfileVersion:1,dependencies:{other:{version:'1',dependencies:{openai:{version:'1'},alias:{version:'npm:@anthropic-ai/sdk@1'}}}}}));
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.deepEqual(ids(r),['npm:@anthropic-ai/sdk','npm:openai']);
});
test('large lockfiles are bounded separately from source files',t=>{
  const {root,put}=fixture(t);
  put('package-lock.json',JSON.stringify({lockfileVersion:3,packages:{'node_modules/openai':{version:'1'},'node_modules/other':{description:'x'.repeat(limits.maxFileBytes)}}}));
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.deepEqual(ids(r),['npm:openai']);
  put('package-lock.json',Buffer.alloc(limits.maxLockBytes+1,65));
  assert.equal(scan(root).coverage.complete,false);
});
test('invalid binary and UTF-8 bytes count against actual read budget',t=>{
  const {root,put}=fixture(t);
  put('a.js',Buffer.from([0,1,2]));put('b.py',Buffer.from([0xc0,0xaf]));put('c.js','');
  const r=scan(root);assert.equal(r.coverage.complete,false);assert.equal(r.coverage.bytes,5);assert.equal(r.coverage.files,1);
});
test('invalid manifest dependency types cannot produce complete inventory',t=>{
  const {root,put}=fixture(t);
  put('package.json','{"dependencies":{"openai":null}}');assert.equal(scan(root).coverage.complete,false);
});
test('requirements input files and observed catalog additions',t=>{
  const {root,put}=fixture(t);
  put('requirements-dev.in','openai>=1\n');put('app.py','DEFAULT_MODEL = "gpt-6.3-astra"\n');put('package.json','{"dependencies":{"@modelcontextprotocol/core":"1"}}');
  assert.deepEqual(ids(scan(root)),['model:gpt-6.3-astra','npm:@modelcontextprotocol/core','python:openai']);
});
test('legacy malformed lock tree and entry bounds are incomplete',t=>{
  const {root,put}=fixture(t);
  put('package-lock.json','{"lockfileVersion":1,"dependencies":{"openai":{"dependencies":null}}}');
  assert.equal(scan(root).coverage.complete,false);
  const packages={};for(let i=0;i<=limits.maxLockEntries;i++)packages['node_modules/p'+i]={};
  put('package-lock.json',JSON.stringify({lockfileVersion:3,packages}));
  assert.equal(scan(root).coverage.complete,false);
});
test('unsafe relative evidence paths cannot be approved or snapshotted',t=>{
  if(process.platform==='win32'){t.skip('Control characters cannot be created in Windows filenames');return;}
  const {root,put}=fixture(t);put('unsafe\nfile.js',"import x from 'openai';");
  const r=scan(root);assert.equal(r.coverage.complete,false);assert.equal(r.findings.length,0);assert.throws(()=>candidate(r));
});

test('URL evidence uses actual parsed HTTPS host and does not report embedded redirect URLs',t=>{
  const {root,put}=fixture(t);
  put('app.js',[
    "const a='https://api.openai.com.evil.test';",
    "const b='https://api.openai.com@evil.test';",
    "const c='https://api.openai.com:password@evil.test';",
    "const d='https://evil.test/?url=https://api.openai.com';",
    "const e='https://api.openai.com:8443/v1';",
    "const f='https://api.anthropic.com/v1';",
    "const g='https://api.openai.com:443/v1?key=PRIVATE';"
  ].join('\n'));
  const r=scan(root);assert.deepEqual(ids(r),['endpoint:api.anthropic.com','endpoint:api.openai.com']);
  assert.equal(r.findings.find(f=>f.id==='endpoint:api.openai.com').line,7);
  assert.ok(!JSON.stringify(r).includes('PRIVATE'));
});
test('requirements filename classification handles long separators and valid suffixes',t=>{
  const {root,put}=fixture(t);
  put('requirements-dev-extra.in','openai>=1\n');
  put('requirements'+ '-'.repeat(180)+'.txt','anthropic>=1\n');
  put('requirements'+ '-'.repeat(180)+'.ignored','groq>=1\n');
  assert.deepEqual(ids(scan(root)),['python:anthropic','python:openai']);
});
