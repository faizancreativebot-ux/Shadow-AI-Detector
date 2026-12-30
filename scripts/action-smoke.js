import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {scan,candidate} from '../src/scanner.js';
const root=mkdtempSync(join(tmpdir(),'shadow-action-'));
try {
  const base=join(root,'base'),head=join(root,'candidate'),policy=join(root,'approved.json'),output=join(root,'output');
  mkdirSync(base);mkdirSync(head);
  writeFileSync(join(base,'app.py'),'import openai\n');
  writeFileSync(join(head,'app.py'),'import openai\n');
  writeFileSync(policy,JSON.stringify(candidate(scan(base))));
  const run=expected=>{
    writeFileSync(output,'');
    const r=spawnSync('bash',['scripts/ci-gate.sh'],{encoding:'utf8',timeout:30000,env:{...process.env,SHADOW_AI_BASE:base,SHADOW_AI_CANDIDATE:head,SHADOW_AI_APPROVED:policy,SHADOW_AI_ACTION_PATH:process.cwd(),SHADOW_AI_FAIL_ON_ADDED:'false',RUNNER_TEMP:root,GITHUB_OUTPUT:output}});
    assert.equal(r.status,expected,r.stderr);
    const path=readFileSync(output,'utf8').trim().slice('report-path='.length);
    return JSON.parse(readFileSync(path,'utf8'));
  };
  assert.equal(run(0).status,'matched');
  writeFileSync(join(head,'app.py'),'import openai\nimport anthropic\n');
  assert.equal(run(1).status,'unapproved');
  writeFileSync(join(head,'mcp.json'),'{broken');
  assert.equal(run(2).status,'incomplete');
  console.log('Composite action runner smoke passed: match, drift, incomplete.');
} finally {rmSync(root,{recursive:true,force:true});}
