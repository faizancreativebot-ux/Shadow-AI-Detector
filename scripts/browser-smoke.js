// Actual Chrome rendering over a private CDP pipe, not a network debugger.
import {spawn} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {scan,candidate,compare} from '../src/scanner.js';
import {htmlReport} from '../src/reports.js';
const root=mkdtempSync(join(tmpdir(),'shadow-browser-'));
let chrome;
async function until(fn,stage,timeout=45000) {
  const end=Date.now()+timeout;
  while(Date.now()<end){try{const v=await fn();if(v)return v;}catch{}await delay(100);}
  throw Error('Browser smoke timeout: '+stage);
}
try {
  const base=join(root,'base'),head=join(root,'candidate');
  mkdirSync(base);mkdirSync(head);
  writeFileSync(join(base,'app.py'),'import openai\n');
  writeFileSync(join(head,'app.py'),'import openai\nimport anthropic\n');
  const report=scan(head);report.approval=compare(report,candidate(scan(base)));
  // Exercise real browser escaping as well as search and status filtering.
  const bad=report.findings.find(f=>f.id==='python:anthropic');
  const unapproved=report.approval.unapproved.find(f=>f.id===bad.id);
  bad.path='x<img src=x onerror=alert(1)>.py';unapproved.path=bad.path;
  const path=join(root,'report.html');writeFileSync(path,htmlReport(report,JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8')).version,true));
  const profile=join(root,'profile');mkdirSync(profile);
  chrome=spawn(process.env.CHROME_BIN||'google-chrome',['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-pipe','--user-data-dir='+profile,'about:blank'],{stdio:['ignore','ignore','pipe','pipe','pipe']});
  let browserLog='';chrome.stderr.on('data',chunk=>{browserLog=(browserLog+chunk.toString()).slice(-4000);});
  const input=chrome.stdio[3],output=chrome.stdio[4];
  let id=0,buffer='',sessionId;const pending=new Map(),exceptions=[],network=[];
  function failAll(error){for(const {reject,timeout} of pending.values()){clearTimeout(timeout);reject(error);}pending.clear();}
  chrome.once('error',failAll);chrome.once('exit',code=>failAll(Error('Chrome exited '+code+' | '+browserLog)));
  input.on('error',failAll);output.on('error',failAll);
  output.setEncoding('utf8');
  output.on('data',chunk=>{
    buffer+=chunk;
    let boundary;
    while((boundary=buffer.indexOf('\0'))>=0){
      const raw=buffer.slice(0,boundary);buffer=buffer.slice(boundary+1);if(!raw)continue;
      const m=JSON.parse(raw);
      if(m.id&&pending.has(m.id)){const {resolve,reject,timeout}=pending.get(m.id);clearTimeout(timeout);pending.delete(m.id);m.error?reject(Error(m.error.message)):resolve(m.result);}
      if(m.sessionId===sessionId&&m.method==='Runtime.exceptionThrown')exceptions.push(m.params.exceptionDetails.text);
      if(m.sessionId===sessionId&&m.method==='Network.requestWillBeSent')network.push(m.params.request.url);
    }
  });
  const send=(method,params={},session=sessionId,ms=15000)=>new Promise((resolve,reject)=>{
    const n=++id,timeout=setTimeout(()=>{pending.delete(n);reject(Error('CDP timeout: '+method+' | '+browserLog));},ms);
    pending.set(n,{resolve,reject,timeout});
    input.write(JSON.stringify({id:n,method,params,...(session?{sessionId:session}:{})})+'\0');
  });
  const target=await until(async()=>{const r=await send('Target.getTargets',{},null,45000);return r.targetInfos.find(t=>t.type==='page');},'page discovery',60000);
  sessionId=(await send('Target.attachToTarget',{targetId:target.targetId,flatten:true},null)).sessionId;
  const evaluate=async expression=>{
    const r=await send('Runtime.evaluate',{expression,returnByValue:true});
    if(r.exceptionDetails)throw Error('Browser evaluation failed');
    return r.result.value;
  };
  await send('Runtime.enable');await send('Network.enable');await send('Page.enable');
  await send('Page.navigate',{url:pathToFileURL(path).href});
  await until(()=>evaluate("document.readyState==='complete'&&document.getElementById('visible')?.textContent==='2 of 2 evidence rows'"),'report load');
  assert.equal(await evaluate("document.querySelector('h1').textContent"),'AI integration inventory');
  assert.equal(await evaluate("getComputedStyle(document.body).backgroundColor"),'rgb(16, 21, 29)');
  assert.equal(await evaluate("document.querySelectorAll('img').length"),0);
  assert.equal(await evaluate("document.scripts.length"),1);
  await evaluate("(()=>{const q=document.getElementById('search');q.value='anthropic';q.dispatchEvent(new Event('input'));})()");
  assert.equal(await evaluate("document.getElementById('visible').textContent"),'1 of 2 evidence rows');
  assert.equal(await evaluate("document.querySelector('#inventory tr[data-state=approved]').hidden"),true);
  await evaluate("(()=>{const q=document.getElementById('search'),s=document.getElementById('state');q.value='';s.value='approved';s.dispatchEvent(new Event('change'));})()");
  assert.equal(await evaluate("document.querySelector('#inventory tr[data-state=unapproved]').hidden"),true);
  assert.equal(await evaluate("document.getElementById('visible').textContent"),'1 of 2 evidence rows');
  await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
  assert.equal(await evaluate("document.documentElement.scrollWidth<=window.innerWidth"),true);
  assert.deepEqual(exceptions,[]);
  assert.ok(network.every(url=>!/^https?:/i.test(url)),'Unexpected remote request');
  console.log('Actual Chrome offline report passed: CSP script and style, escaped evidence, search, filter, mobile layout, no remote page requests, private debugger pipe.');
} finally {
  if(chrome&&chrome.exitCode===null){chrome.kill();await Promise.race([new Promise(r=>chrome.once('exit',r)),delay(2000)]);}
  rmSync(root,{recursive:true,force:true});
}
