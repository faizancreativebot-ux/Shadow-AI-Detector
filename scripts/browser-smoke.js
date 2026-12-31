// Actual Chrome rendering of a synthetic offline report. No browser package
// or downloaded driver is needed. Run on the isolated Ubuntu CI runner.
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
let chrome,socket;
async function until(fn,stage,timeout=45000) {
  const end=Date.now()+timeout;
  while(Date.now()<end) {
    try {const v=await fn();if(v)return v;}catch{}
    await delay(100);
  }
  throw Error('Browser smoke timeout: '+stage);
}
try {
  const base=join(root,'base'),head=join(root,'candidate');
  mkdirSync(base);mkdirSync(head);
  writeFileSync(join(base,'app.py'),'import openai\n');
  writeFileSync(join(head,'app.py'),'import openai\nimport anthropic\n');
  const report=scan(head);report.approval=compare(report,candidate(scan(base)));
  const path=join(root,'report.html');writeFileSync(path,htmlReport(report,JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8')).version,true));
  const profile=join(root,'profile');mkdirSync(profile);
  chrome=spawn(process.env.CHROME_BIN||'google-chrome',['--headless=new','--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{stdio:['ignore','ignore','pipe']});
  let browserLog='';chrome.stderr.on('data',chunk=>{browserLog=(browserLog+chunk.toString()).slice(-4000);});
  let startupError;chrome.once('error',e=>{startupError=e;});
  const port=await until(()=>readFileSync(join(profile,'DevToolsActivePort'),'utf8').split('\n')[0],'DevTools startup').catch(e=>{throw Error((startupError?.message??e.message)+' | '+browserLog);});
  assert.match(port,/^\d+$/);
  const targets=await until(async()=>{const r=await fetch('http://127.0.0.1:'+port+'/json/list',{signal:AbortSignal.timeout(1000)});const list=await r.json();return list.find(t=>t.type==='page');},'page discovery');
  socket=new WebSocket(targets.webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{const timeout=setTimeout(()=>reject(Error('Chrome websocket open timeout')),15000);socket.addEventListener('open',()=>{clearTimeout(timeout);resolve();},{once:true});socket.addEventListener('error',()=>{clearTimeout(timeout);reject(Error('Chrome websocket failed'));},{once:true});});
  let id=0;const pending=new Map(),exceptions=[],network=[];
  socket.addEventListener('message',event=>{
    const m=JSON.parse(event.data);
    if(m.id&&pending.has(m.id)){const {resolve,reject,timeout}=pending.get(m.id);clearTimeout(timeout);pending.delete(m.id);m.error?reject(Error(m.error.message)):resolve(m.result);}
    if(m.method==='Runtime.exceptionThrown')exceptions.push(m.params.exceptionDetails.text);
    if(m.method==='Network.requestWillBeSent')network.push(m.params.request.url);
  });
  const send=(method,params={})=>new Promise((resolve,reject)=>{
    const n=++id,timeout=setTimeout(()=>{pending.delete(n);reject(Error('CDP timeout: '+method));},15000);
    pending.set(n,{resolve,reject,timeout});socket.send(JSON.stringify({id:n,method,params}));
  });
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
  console.log('Actual Chrome offline report passed: CSP script and style, search, filter, mobile layout, no remote page requests.');
} finally {
  socket?.close();
  if(chrome&&chrome.exitCode===null){chrome.kill();await Promise.race([new Promise(r=>chrome.once('exit',r)),delay(2000)]);}
  rmSync(root,{recursive:true,force:true});
}
