import {createHash} from 'node:crypto';
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const key=f=>JSON.stringify([f.id,f.path,f.signal]);
const style=String.raw`*{box-sizing:border-box}body{margin:0;background:#10151d;color:#e8edf4;font:15px/1.55 system-ui,sans-serif}main{max-width:1240px;margin:auto;padding:36px 24px 60px}header{border-bottom:1px solid #303b49;padding-bottom:24px}h1{font-size:clamp(28px,4vw,42px);line-height:1.2;margin:8px 0}h2{font-size:20px;margin:30px 0 12px}p{color:#b1bfce}small,.muted{color:#aebdcd}.eyebrow{font-size:12px;letter-spacing:2px;color:#82dbbc;font-weight:700}.status{font-weight:700;color:#82dbbc}.status.warn{color:#ffd18b}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:24px 0}.metric,.panel{border:1px solid #303b49;background:#19212b;border-radius:10px;padding:16px}.metric span{display:block;font-size:26px;font-weight:700;overflow-wrap:anywhere}.metric small{display:block}.barrow{display:grid;grid-template-columns:minmax(100px,180px) 1fr 52px;align-items:center;gap:10px;margin:9px 0;overflow-wrap:anywhere}.barrow meter{width:100%;height:16px;accent-color:#82dbbc}.controls{display:flex;flex-wrap:wrap;gap:12px;align-items:end;margin:16px 0}.controls label{display:grid;gap:4px;color:#bdcada}.controls input,.controls select{background:#10151d;border:1px solid #536173;border-radius:6px;color:#f0f4f9;font:inherit;padding:9px;max-width:100%}.controls input{width:310px}a{color:#82dbbc}.tablewrap{overflow:auto;border:1px solid #303b49;border-radius:8px}table{border-collapse:collapse;width:100%;text-align:left;min-width:650px}th,td{padding:11px 12px;border-bottom:1px solid #303b49;vertical-align:top;overflow-wrap:anywhere}th{background:#202b37;color:#d2e0ee;font-size:12px}td{font-size:13px}td:first-child{max-width:300px}td:nth-child(3){max-width:380px}tr:last-child td{border-bottom:0}code{font-family:ui-monospace,monospace;font-size:12px}.pill{display:inline-block;border:1px solid #536173;border-radius:99px;padding:2px 9px;white-space:nowrap}.unapproved,.added{color:#ffd18b;border-color:#a87a3b}.approved{color:#82dbbc;border-color:#3b846c}.removed{color:#b5c1ce}.warning{border-left:3px solid #d69c4c;padding:12px 16px;background:#26241f;color:#f1d6a7}footer{margin-top:32px;color:#aebdcd;font-size:12px} [hidden]{display:none!important} :focus-visible{outline:2px solid #82dbbc;outline-offset:3px}@media(max-width:600px){main{padding:24px 14px}.controls input{width:100%}.barrow{grid-template-columns:100px 1fr 36px}}@media print{body{background:white;color:black}.panel,.metric,th{background:white;color:black}.muted,p,small,footer,.status{color:#333}.controls{display:none}table{min-width:0}td,th{border-color:#ccc}}`;
export const filterScript=String.raw`(()=>{const q=document.getElementById('search'),f=document.getElementById('state'),count=document.getElementById('visible'),rows=Array.from(document.querySelectorAll('#inventory tbody tr[data-state]'));function update(){const needle=q.value.trim().toLowerCase(),state=f.value;let n=0;for(const row of rows){const visible=(!needle||row.textContent.toLowerCase().includes(needle))&&(!state||row.dataset.state===state);row.hidden=!visible;if(visible)n++;}count.textContent=n+' of '+rows.length+' evidence rows';}q.addEventListener('input',update);f.addEventListener('change',update);update();})();`;
const hash=text=>createHash('sha256').update(text).digest('base64');
const states={observed:'Observed',approved:'Approved',unapproved:'Unapproved',added:'Added',removed:'Removed'};
function scanRows(report) {
  const unapproved=new Set((report.approval?.unapproved??[]).map(key));
  return report.findings.map(f=>({...f,state:report.approval?(unapproved.has(key(f))?'unapproved':'approved'):'observed'}));
}
function changeRows(delta) {
  return [...delta.added.map(f=>({...f,state:'added'})),...delta.removed.map(f=>({...f,state:'removed'}))];
}
export function reportView(report,version,gateFailed=false) {
  const type=report.type??'scan';
  if(type==='shadow-ai-diff') {
    return {title:'Historical comparison',version,status:gateFailed?'New evidence detected':'Comparison complete',warn:gateFailed,rows:changeRows(report),changes:null,warnings:[],metrics:[['Before',report.counts.before],['After',report.counts.after],['Added',report.counts.added],['Removed',report.counts.removed],['Unchanged',report.unchanged]],note:'Evidence changes are not automatically policy violations. Both snapshots use the same scanner version.'};
  }
  if(type==='shadow-ai-review') {
    const incomplete=report.status==='incomplete';
    return {title:'Pull request review',version,status:incomplete?'Incomplete scan':report.status==='unapproved'?'Unapproved evidence':gateFailed?'New evidence detected':'Approved inventory matched',warn:incomplete||gateFailed||report.status==='unapproved',rows:scanRows({findings:report.findings,approval:report.approval}),changes:report.changes?changeRows(report.changes):null,warnings:[...report.warnings.base.map(w=>({...w,side:'Base'})),...report.warnings.candidate.map(w=>({...w,side:'Candidate'}))],metrics:[['Candidate evidence',report.findings.length],['Unapproved',report.approval.unapproved.length],['Added',report.changes?.counts.added??'Unknown'],['Removed',report.changes?.counts.removed??'Unknown'],['Base files',report.coverage.base.files],['Candidate files',report.coverage.candidate.files]],note:incomplete?'At least one scan is incomplete. No definitive change list is available; partial approval results are not a clean bill of health.':'Candidate evidence is checked against the supplied trusted inventory. Approval does not prove security.'};
  }
  const incomplete=!report.coverage.complete;
  return {title:'AI integration inventory',version,status:incomplete?'Incomplete scan':report.approval?(report.approval.status==='matched'?'Approved inventory matched':'Unapproved evidence'):'Observations only',warn:incomplete||gateFailed||report.approval?.status==='unapproved',rows:scanRows(report),changes:null,warnings:report.warnings,metrics:[['Files scanned',report.coverage.files],['Evidence rows',report.findings.length],['Distinct IDs',new Set(report.findings.map(f=>f.id)).size],['Unapproved',report.approval?.unapproved.length??'Not checked'],['Stale approvals',report.approval?.stale.length??'Not checked'],['Skipped links',report.coverage.skippedLinks]],note:incomplete?'Some eligible inputs were not scanned or parsed. Treat all findings as partial.':report.approval?'Approval is based on integration ID and relative file, not runtime behavior or security.':'No approval inventory supplied. Observations are not unauthorized activity.'};
}
function rowHtml(f) {
  return '<tr data-state="'+esc(f.state)+'"><td><code>'+esc(f.id)+'</code></td><td>'+esc(f.family??'—')+'</td><td><code>'+esc(f.path)+(f.line?':'+esc(f.line):'')+'</code></td><td>'+esc(f.signal)+'</td><td>'+esc(f.context??'—')+'</td><td><span class="pill '+esc(f.state)+'">'+esc(states[f.state])+'</span></td></tr>';
}
const table=(rows,id='')=>'<div class="tablewrap"><table '+(id?'id="'+id+'"':'')+'><thead><tr><th scope="col">Integration</th><th scope="col">Family</th><th scope="col">Location</th><th scope="col">Evidence</th><th scope="col">Context</th><th scope="col">Status</th></tr></thead><tbody>'+rows.map(rowHtml).join('')+'</tbody></table></div>';
export function htmlReport(report,version,gateFailed=false) {
  const v=reportView(report,version,gateFailed),families=new Map();
  for(const f of v.rows) {
    const family=f.family??f.id.split(':')[0];families.set(family,(families.get(family)??0)+1);
  }
  const groups=[...families].sort((a,b)=>b[1]-a[1]||(a[0]<b[0]?-1:1));
  const max=Math.max(1,...groups.map(g=>g[1]));
  const csp="default-src 'none'; script-src 'sha256-"+hash(filterScript)+"'; style-src 'sha256-"+hash(style)+"'; base-uri 'none'; form-action 'none'";
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="'+esc(csp)+'"><title>Shadow AI Detector | '+esc(v.title)+'</title><style>'+style+'</style></head><body><main><header><div class="eyebrow">SHADOW AI DETECTOR / LOCAL REPORT</div><h1>'+esc(v.title)+'</h1><div class="status'+(v.warn?' warn':'')+'">'+esc(v.status)+'</div><p>'+esc(v.note)+'</p><small>Scanner v'+esc(v.version)+' · Static evidence · Offline report</small></header><div class="metrics">'+v.metrics.map(([label,value])=>'<div class="metric"><small>'+esc(label)+'</small><span>'+esc(value)+'</span></div>').join('')+'</div><h2>Evidence breakdown</h2><div class="panel">'+(groups.length?groups.map(([name,count])=>'<div class="barrow"><span>'+esc(name)+'</span><meter min="0" max="'+max+'" value="'+count+'" aria-label="'+esc(name)+' evidence"></meter><strong>'+count+'</strong></div>').join(''):'<p>No evidence in this report.</p>')+'</div><h2>Evidence inventory</h2><div class="controls"><label>Search inventory<input id="search" type="search" placeholder="Integration, path or evidence"></label><label>Status<select id="state"><option value="">All statuses</option>'+Object.entries(states).filter(([state])=>v.rows.some(f=>f.state===state)).map(([state,label])=>'<option value="'+state+'">'+label+'</option>').join('')+'</select></label><span id="visible" role="status">'+v.rows.length+' evidence rows</span></div>'+table(v.rows,'inventory')+(v.changes?'<h2>Historical changes</h2>'+table(v.changes):'')+(v.warnings.length?'<h2>Coverage warnings</h2><div class="warning">'+v.warnings.map(w=>'<div>'+esc(w.side??'')+' '+esc(w.code)+' <code>'+esc(w.path)+'</code></div>').join('')+'</div>':'')+'<footer>Evidence counts are not counts of running AI services or vulnerabilities. Paths can be sensitive. Keep this report private. No remote assets, telemetry or network requests are required.</footer></main><script>'+filterScript+'</script></body></html>';
}
const rules=[
  {id:'AI-INVENTORY',name:'AIIntegrationObserved',shortDescription:{text:'AI integration evidence observed'},defaultConfiguration:{level:'note'}},
  {id:'AI-UNAPPROVED',name:'AIIntegrationUnapproved',shortDescription:{text:'AI integration outside approved inventory'},defaultConfiguration:{level:'warning'}},
  {id:'AI-ADDED',name:'AIIntegrationAdded',shortDescription:{text:'AI integration evidence added'},defaultConfiguration:{level:'note'}}
];
function uri(path) {
  if(typeof path!=='string'||!path||path.split('/').some(s=>!s||s==='.'||s==='..'))throw Error('Invalid report path');
  return path.split('/').map(s=>encodeURIComponent(s).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase())).join('/');
}
export function sarifReport(report,version,gateFailed=false) {
  const v=reportView(report,version,gateFailed);
  // Removed evidence has no current source location; omit from SARIF results.
  // Observations are notes, not CVEs. Approved evidence is omitted.
  const rows=v.rows.filter(f=>f.state!=='removed'&&f.state!=='approved');
  if(report.type==='shadow-ai-review'&&report.changes) {
    const unapproved=new Set(rows.map(key));
    for(const f of report.changes.added)if(!unapproved.has(key(f)))rows.push({...f,state:'added'});
  }
  const results=rows.map(f=>{
    const ruleIndex=f.state==='unapproved'?1:f.state==='added'?2:0;
    const physicalLocation={artifactLocation:{uri:uri(f.path)}};
    if(Number.isInteger(f.line)&&f.line>0)physicalLocation.region={startLine:f.line};
    return {ruleId:rules[ruleIndex].id,ruleIndex,level:ruleIndex===1?'warning':'note',
      message:{text:rules[ruleIndex].shortDescription.text+': '+f.id+' ('+f.signal+')'},
      locations:[{physicalLocation}],
      partialFingerprints:{evidenceIdentity:createHash('sha256').update(key(f)).digest('hex')},
      properties:{integrationId:f.id,signal:f.signal,state:f.state}};
  });
  const complete=report.type==='shadow-ai-review'?report.status!=='incomplete':report.type==='shadow-ai-diff'?true:report.coverage.complete;
  return {$schema:'https://json.schemastore.org/sarif-2.1.0.json',version:'2.1.0',runs:[{
    tool:{driver:{name:'Shadow AI Detector',version,informationUri:'https://github.com/faizancreativebot-ux/Shadow-AI-Detector',rules}},
    invocations:[{executionSuccessful:complete,toolExecutionNotifications:complete?[]:[{level:'warning',message:{text:'Scan coverage incomplete. Results are partial.'}}]}],
    results,properties:{coverageComplete:complete,reportStatus:v.status,gateFailed}
  }]};
}
