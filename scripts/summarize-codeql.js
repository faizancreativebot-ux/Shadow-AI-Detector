import {readdirSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import assert from 'node:assert/strict';
const dir=process.argv[2],files=readdirSync(dir).filter(f=>f.endsWith('.sarif'));
assert.ok(files.length,'Expected a SARIF analysis report');
const results=[];
for(const file of files){
  const sarif=JSON.parse(readFileSync(join(dir,file),'utf8'));
  assert.equal(sarif.version,'2.1.0');
  assert.ok(sarif.runs?.length);
  for(const run of sarif.runs){
    assert.ok(run.invocations?.every(i=>i.executionSuccessful!==false)??true,'Analysis invocation unsuccessful');
    for(const r of run.results??[])results.push({rule:r.ruleId,level:r.level??'unspecified',path:r.locations?.[0]?.physicalLocation?.artifactLocation?.uri??null,line:r.locations?.[0]?.physicalLocation?.region?.startLine??null});
  }
}
console.log('SHADOW_AI_CODEQL '+JSON.stringify({reports:files.length,findings:results.length,results:results.slice(0,100)}));
if(results.length)process.exitCode=1;
