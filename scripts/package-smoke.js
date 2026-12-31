// Run via npm run smoke:package. Install the actual tarball offline, outside
// the source checkout, and execute the installed CLI against synthetic fixtures.
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const npm=process.env.npm_execpath;
if(!npm)throw Error('Run through npm run smoke:package');
const work=mkdtempSync(join(tmpdir(),'shadow-ai-package-'));
const exec=(script,args,expected=0,cwd=process.cwd())=>{
  const r=spawnSync(process.execPath,[script,...args],{encoding:'utf8',cwd,timeout:60000,maxBuffer:4*1024*1024});
  assert.equal(r.status,expected,r.error?.message??r.stderr);
  return r.stdout;
};
try {
  const packed=JSON.parse(exec(npm,['pack','--json','--ignore-scripts','--pack-destination',work]));
  assert.equal(packed.length,1);
  const names=packed[0].files.map(f=>f.path);
  for(const path of ['src/cli.js','src/scanner.js','src/catalog.js','src/formats.js','src/toml-evidence.js','src/history.js','src/reports.js','src/endpoint-cli.js','src/endpoint/Baseline.psm1','src/endpoint/Intelligence.psm1','src/endpoint/native/NativeSupport.cs','src/endpoint/native/HistoryStore.cs','src/endpoint/Privacy.psm1','src/endpoint/Inspect.ps1','src/desktop/Desktop.ps1','src/desktop/Window.xaml','Start-ShadowAI.cmd','README.md','LICENSE','SECURITY.md','CHANGELOG.md'])assert.ok(names.includes(path),path);
  assert.ok(!names.some(p=>p.startsWith('test/')||p.startsWith('.git/')));
  const tarball=join(work,packed[0].filename);
  exec(npm,['install','--prefix',work,'--offline','--ignore-scripts','--no-audit','--no-fund','--package-lock=false',tarball]);
  const cli=join(work,'node_modules','shadow-ai-detector','src','cli.js');
  const target=mkdtempSync(join(work,'fixture-'));
  const approval=join(work,'approved.json');
  writeFileSync(join(target,'deno.jsonc'),'{"imports":{"ai":"npm:openai@4",},}');
  const base=exec(cli,['baseline',target],0,work);
  writeFileSync(approval,base);
  const report=JSON.parse(exec(cli,['scan',target,'--json','--approved',approval,'--fail-on-unapproved'],0,work));
  assert.equal(report.approval.status,'matched');
  assert.equal(report.findings[0].id,'npm:openai');
  const old=join(work,'old.json'),next=join(work,'next.json');
  writeFileSync(old,exec(cli,['snapshot',target],0,work));
  writeFileSync(join(target,'app.py'),'import anthropic\n');
  writeFileSync(next,exec(cli,['snapshot',target],0,work));
  assert.equal(JSON.parse(exec(cli,['diff',old,next,'--json','--fail-on-added'],1,work)).counts.added,1);
  assert.ok(exec(cli,['scan',target,'--html','--approved',approval,'--fail-on-unapproved'],1,work).includes('Unapproved evidence'));
  assert.equal(JSON.parse(exec(cli,['scan',target,'--sarif','--approved',approval,'--fail-on-unapproved'],1,work)).runs[0].results[0].ruleId,'AI-UNAPPROVED');
  const delta=JSON.parse(exec(cli,['scan',target,'--json','--approved',approval,'--fail-on-unapproved'],1,work));
  assert.equal(delta.approval.unapproved[0].id,'python:anthropic');
  writeFileSync(join(target,'mcp.json'),'{broken');
  assert.equal(JSON.parse(exec(cli,['scan',target,'--json'],2,work)).coverage.complete,false);
  console.log('Installed tarball smoke passed: baseline, match, drift, incomplete scan.');
} finally {rmSync(work,{recursive:true,force:true});}
