#!/usr/bin/env node
import { readFileSync, statSync } from 'node:fs';
import { scan, candidate, compare } from './scanner.js';
const {version}=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8'));
const help='Shadow AI Detector v'+version+'\nUsage:\n  shadow-ai scan [directory] [--json] [--approved file] [--fail-on-unapproved]\n  shadow-ai baseline [directory]\n\nExit codes: 0 completed; 1 unapproved findings (gate only); 2 invalid input or incomplete scan.\nBaseline is a candidate for human review, not automatic approval.\n';
function main(args) {
  if(!args.length||args.length===1&&['--help','-h','help'].includes(args[0])) {process.stdout.write(help);return 0;}
  const command=args.shift();
  if(!['scan','baseline'].includes(command)) throw Error('Invalid command');
  let root='.',hasRoot=false,json=false,approved,fail=false;
  while(args.length) {
    const arg=args.shift();
    if(command==='scan'&&arg==='--json'&&!json) json=true;
    else if(command==='scan'&&arg==='--approved'&&!approved) {
      approved=args.shift();if(!approved||approved.startsWith('-')) throw Error('Missing approval inventory path');
    } else if(command==='scan'&&arg==='--fail-on-unapproved'&&!fail) fail=true;
    else if(!arg.startsWith('-')&&!hasRoot) {root=arg;hasRoot=true;}
    else throw Error('Invalid or duplicate argument');
  }
  if(fail&&!approved) throw Error('Approval inventory required for gate');
  let policy;
  if(approved) {
    const st=statSync(approved);
    if(!st.isFile()||st.size>8*1024*1024) throw Error('Invalid approval inventory file');
    policy=JSON.parse(readFileSync(approved,'utf8'));
  }
  const report=scan(root);
  if(command==='baseline') {
    if(!report.coverage.complete) {console.error('Incomplete scan; no baseline candidate generated.');return 2;}
    console.log(JSON.stringify(candidate(report),null,2));return 0;
  }
  if(approved) report.approval=compare(report,policy);
  if(json) console.log(JSON.stringify(report,null,2));
  else {
    console.log('Shadow AI Detector | static inventory');
    console.log('Files scanned: '+report.coverage.files+' | Findings: '+report.findings.length+' | Coverage: '+(report.coverage.complete?'complete within scope':'INCOMPLETE'));
    for(const f of report.findings) console.log(f.kind+' '+f.id+' '+JSON.stringify(f.path)+(f.line?':'+f.line:'')+' ['+f.signal+']');
    if(report.approval) console.log('Approval: '+report.approval.status+' | Unapproved evidence: '+report.approval.unapproved.length+' | Stale entries: '+report.approval.stale.length);
    for(const w of report.warnings) console.error(w.code+' '+JSON.stringify(w.path));
  }
  if(!report.coverage.complete) return 2;
  return fail&&report.approval.unapproved.length?1:0;
}
try {process.exitCode=main(process.argv.slice(2));}
catch {console.error('Shadow AI Detector: invalid input or scan could not start. Run --help and check paths and inventory schema.');process.exitCode=2;}
