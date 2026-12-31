// Synthetic, no target code execution. Measures scanner only; not a throughput SLA.
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import {scan,limits} from '../src/scanner.js';
const root=mkdtempSync(join(tmpdir(),'shadow-bench-'));
try {
  const groups=60,perGroup=50;
  for(let group=0;group<groups;group++){
    const dir=join(root,'group'+group);mkdirSync(dir);
    for(let i=0;i<perGroup;i++){
      const data=(i%5===0?"import x from 'openai';\n":"const x=1;\n")+'// '+ 'z'.repeat(2048)+'\n';
      writeFileSync(join(dir,'file'+i+'.js'),data);
    }
  }
  writeFileSync(join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{'node_modules/openai':{version:'1'},'node_modules/other':{description:'x'.repeat(3*1024*1024)}}}));
  const durations=[];let last;
  for(let i=0;i<3;i++){const start=performance.now();last=scan(root);durations.push(performance.now()-start);}
  assert.equal(last.coverage.complete,true);assert.equal(last.findings.length,601);assert.equal(last.coverage.files,3001);
  durations.sort((a,b)=>a-b);
  const output={files:last.coverage.files,bytes:last.coverage.bytes,findings:last.findings.length,medianMs:Number(durations[1].toFixed(2)),runsMs:durations.map(x=>Number(x.toFixed(2))),maxRssMiB:Number((process.resourceUsage().maxRSS/1024).toFixed(2)),node:process.version,platform:process.platform};
  console.log('SHADOW_AI_BENCHMARK '+JSON.stringify(output));
  // A second scenario verifies actual read cap even when all inputs are binary.
  const binary=join(root,'binary');mkdirSync(binary);
  const buf=Buffer.alloc(limits.maxFileBytes,0);
  for(let i=0;i<65;i++)writeFileSync(join(binary,'file'+String(i).padStart(2,'0')+'.js'),buf);
  const bounded=scan(binary);assert.equal(bounded.coverage.complete,false);
  assert.equal(bounded.coverage.bytes,limits.maxTotalBytes);
  assert.ok(bounded.warnings.some(w=>w.code==='total-byte-limit'));
  console.log('SHADOW_AI_BYTE_CAP '+JSON.stringify({bytes:bounded.coverage.bytes,complete:bounded.coverage.complete}));
} finally {rmSync(root,{recursive:true,force:true});}
