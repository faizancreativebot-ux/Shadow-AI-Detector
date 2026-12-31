import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {scan,candidate} from '../src/scanner.js';
if(!process.env.RUNNER_TEMP)throw Error('Requires CI runner temp');
const root=join(process.env.RUNNER_TEMP,'shadow-ai-live');
const base=join(root,'base'),head=join(root,'candidate');
mkdirSync(root);mkdirSync(base);mkdirSync(head);
for(const dir of [base,head])writeFileSync(join(dir,'app.py'),'import openai\n');
writeFileSync(join(root,'approved.json'),JSON.stringify(candidate(scan(base))));
