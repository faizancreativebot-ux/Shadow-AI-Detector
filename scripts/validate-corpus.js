// Hand-reviewed labels at pinned commits, not exhaustive repository ground truth.
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {scan} from '../src/scanner.js';
const cases=[
  {name:'mcp-gateway',commit:'7478a361e5b5241e52c4b29084401285feafd124',positive:[
    ['package.json','npm:@modelcontextprotocol/client','manifest:dependencies'],
    ['package.json','npm:@modelcontextprotocol/server','manifest:dependencies'],
    ['package-lock.json','npm:@modelcontextprotocol/core','lock:resolved-npm']
  ],negative:[['package.json','npm:openai'],['src/cli.ts','npm:openai']]},
  {name:'quickstart-node',commit:'7bcc5204b2ed15930746eb1cffee58d9de6c03f9',positive:[
    ['package.json','npm:openai','manifest:dependencies'],
    ['package-lock.json','npm:openai','lock:resolved-npm'],
    ['responses/index.js','npm:openai','source:import'],
    ['responses/index.js','model:gpt-6.3-astra','source:model']
  ],negative:[['package.json','npm:@anthropic-ai/sdk'],['responses/index.js','npm:groq-sdk']]},
  {name:'quickstart-python',commit:'2180c788f6ac6abed41167d95b1daefa5dcee501',positive:[
    ['src/quickstart/api.py','python:openai','source:import'],
    ['src/quickstart/api.py','model:gpt-6.3-astra','source:model'],
    ['examples/chat-basic/app.py','python:openai','source:import'],
    ['pyproject.toml','python:openai','manifest:pyproject']
  ],negative:[['src/quickstart/__init__.py','python:openai'],['src/quickstart/api.py','python:anthropic']]}
];
let tp=0,fn=0,tn=0,fp=0;
for(const c of cases){
  const root=join(process.argv[2]??'validation-inputs',c.name);
  const git=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'});
  assert.equal(git.status,0);assert.equal(git.stdout.trim(),c.commit);
  const r=scan(root);
  const exists=([path,id,signal])=>r.findings.some(f=>f.path===path&&f.id===id&&(!signal||f.signal===signal));
  const missing=c.positive.filter(x=>!exists(x)),unexpected=c.negative.filter(exists);
  tp+=c.positive.length-missing.length;fn+=missing.length;tn+=c.negative.length-unexpected.length;fp+=unexpected.length;
  console.log('SHADOW_AI_CORPUS '+JSON.stringify({name:c.name,commit:c.commit,files:r.coverage.files,bytes:r.coverage.bytes,findings:r.findings.length,completeWithinScope:r.coverage.complete,missing,unexpected,knownUnsupportedLabels:(c.knownGap??[]).filter(x=>!exists(x))}));
  assert.equal(r.coverage.complete,true,'Incomplete scan in supported scope');
}
console.log('SHADOW_AI_LABEL_METRICS '+JSON.stringify({tp,fn,tn,fp,precision:tp/(tp+fp),recall:tp/(tp+fn),scope:'17 selected supported assertions; not repository-wide metrics'}));
assert.equal(fn,0);assert.equal(fp,0);
