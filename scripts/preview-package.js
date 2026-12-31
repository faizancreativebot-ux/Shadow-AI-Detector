// Pack a preview after all matrix jobs pass. This does not publish or tag.
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const dest='preview-artifacts';mkdirSync(dest);
const npm=process.env.npm_execpath;
if(!npm)throw Error('Run npm run preview:package');
const result=spawnSync(process.execPath,[npm,'pack','--ignore-scripts','--json','--pack-destination',dest],{encoding:'utf8',timeout:60000});
assert.equal(result.status,0,result.stderr);
const [pack]=JSON.parse(result.stdout);
assert.match(pack.filename,/^shadow-ai-detector-\d+\.\d+\.\d+\.tgz$/);
const bytes=readFileSync(join(dest,pack.filename)),digest=createHash('sha256').update(bytes).digest('hex');
writeFileSync(join(dest,'SHA256SUMS.txt'),digest+'  '+pack.filename+'\n');
console.log('SHADOW_AI_PREVIEW_PACKAGE '+JSON.stringify({filename:pack.filename,bytes:bytes.length,sha256:digest}));
