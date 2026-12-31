import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {mkdtempSync,writeFileSync,rmSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {htmlReport,sarifReport,filterScript} from '../src/reports.js';
import {scan,candidate,compare} from '../src/scanner.js';
import {snapshot,diffSnapshots,review} from '../src/history.js';
const version='0.4.0',cli=fileURLToPath(new URL('../src/cli.js',import.meta.url));
const run=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),'shadow-report-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const base=join(root,'base'),head=join(root,'head');mkdirSync(base);mkdirSync(head);
  writeFileSync(join(base,'app.py'),'import openai\n');
  writeFileSync(join(head,'app.py'),'import openai\nimport anthropic\n');
  return {root,base,head};
}
test('HTML report escapes untrusted paths and binds static script to CSP',t=>{
  const {head}=fixture(t),r=scan(head);
  r.findings[0].path='x</script><img src=x onerror=alert(1)>.py';
  const html=htmlReport(r,version);
  assert.ok(html.includes('&lt;/script&gt;&lt;img'));
  assert.ok(!html.includes('<img src=x'));
  assert.equal(html.split('<script>').length,2);
  assert.ok(html.includes('<script>'+filterScript+'</script>'));
  const hash=createHash('sha256').update(filterScript).digest('base64');
  assert.ok(html.includes('sha256-'+hash));
  assert.ok(html.includes('Observations only'));
});
test('filter script searches and filters rows without inserting HTML',()=>{
  const control=value=>({value,listeners:{},addEventListener(e,cb){this.listeners[e]=cb;}});
  const search=control(''),state=control(''),visible={textContent:''};
  const rows=[{dataset:{state:'approved'},textContent:'OpenAI app.py'},{dataset:{state:'unapproved'},textContent:'Anthropic app.py'}];
  runInNewContext(filterScript,{document:{getElementById:id=>({search,state,visible})[id],querySelectorAll:()=>rows}});
  assert.equal(visible.textContent,'2 of 2 evidence rows');
  search.value='anthropic';search.listeners.input();assert.equal(rows[0].hidden,true);assert.equal(rows[1].hidden,false);
  state.value='approved';state.listeners.change();assert.equal(visible.textContent,'0 of 2 evidence rows');
  search.value='';search.listeners.input();assert.equal(visible.textContent,'1 of 2 evidence rows');
});
test('HTML distinguishes unknown approval, unapproved evidence and incomplete coverage',t=>{
  const {base,head}=fixture(t),r=scan(head);
  assert.ok(htmlReport(r,version).includes('Not checked'));
  r.approval=compare(r,candidate(scan(base)));
  assert.ok(htmlReport(r,version,true).includes('Unapproved evidence'));
  r.coverage.complete=false;r.warnings=[{code:'eligible-file-not-parsed',path:'mcp.json'}];
  const html=htmlReport(r,version);assert.ok(html.includes('Incomplete scan'));assert.ok(html.includes('Coverage warnings'));
});
test('SARIF uses stable fingerprints and encoded relative file URIs',t=>{
  const {head}=fixture(t),r=scan(head);r.findings[0].path='space #percent%/file.py';
  const out=sarifReport(r,version),item=out.runs[0].results[0];
  assert.equal(out.version,'2.1.0');assert.equal(item.level,'note');
  assert.equal(item.locations[0].physicalLocation.artifactLocation.uri,'space%20%23percent%25/file.py');
  assert.equal(item.locations[0].physicalLocation.region.startLine,2);
  r.findings[0].line=9;assert.deepEqual(sarifReport(r,version).runs[0].results[0].partialFingerprints,item.partialFingerprints);
});
test('SARIF omits approved observations and flags unapproved evidence as warnings',t=>{
  const {base,head}=fixture(t),r=scan(head);r.approval=compare(r,candidate(scan(base)));
  const results=sarifReport(r,version,true).runs[0].results;
  assert.equal(results.length,1);assert.equal(results[0].ruleId,'AI-UNAPPROVED');assert.equal(results[0].level,'warning');
  r.coverage.complete=false;
  assert.equal(sarifReport(r,version).runs[0].invocations[0].executionSuccessful,false);
});
test('historical reports show removed evidence only in HTML, not SARIF',t=>{
  const {base,head}=fixture(t);writeFileSync(join(head,'app.py'),'import anthropic\n');
  const delta=diffSnapshots(snapshot(scan(base),version),snapshot(scan(head),version));
  const html=htmlReport(delta,version);assert.ok(html.includes('Historical comparison'));assert.ok(html.includes('python:openai'));
  const results=sarifReport(delta,version).runs[0].results;
  assert.equal(results.length,1);assert.equal(results[0].ruleId,'AI-ADDED');
});
test('PR HTML contains current inventory and change summary; SARIF avoids duplicate additions',t=>{
  const {base,head}=fixture(t),r=review(base,head,candidate(scan(base)),version);
  assert.ok(htmlReport(r,version,true).includes('Historical changes'));
  assert.equal(sarifReport(r,version,true).runs[0].results.length,1);
  const approved=review(base,head,candidate(scan(head)),version);
  assert.equal(sarifReport(approved,version).runs[0].results[0].ruleId,'AI-ADDED');
});
test('CLI preserves gate exit codes for HTML and SARIF; rejects conflicting formats',t=>{
  const {root,base,head}=fixture(t),policy=join(root,'approved.json');
  writeFileSync(policy,JSON.stringify(candidate(scan(base))));
  for(const format of ['--html','--sarif']) {
    const r=run('scan',head,format,'--approved',policy,'--fail-on-unapproved');
    assert.equal(r.status,1,r.stderr);assert.ok(r.stdout.length>100);
    assert.equal(run('pr-check',base,head,'--approved',policy,format).status,1);
  }
  writeFileSync(join(head,'mcp.json'),'{broken');
  assert.equal(run('scan',head,'--html').status,2);
  const r=run('scan',head,'--sarif');assert.equal(r.status,2);assert.equal(JSON.parse(r.stdout).runs[0].invocations[0].executionSuccessful,false);
  assert.equal(run('scan',head,'--json','--html').status,2);
});
