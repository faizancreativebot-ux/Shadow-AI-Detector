#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { readJsonFile, snapshot, diffSnapshots, review } from './history.js';
import { scan, candidate, compare } from './scanner.js';
const {version}=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8'));
const help='Shadow AI Detector v'+version+'\nUsage:\n  shadow-ai scan [directory] [--json] [--approved file] [--fail-on-unapproved]\n  shadow-ai baseline [directory]\n  shadow-ai snapshot [directory]\n  shadow-ai diff before.json after.json [--json] [--fail-on-added]\n  shadow-ai pr-check base-directory candidate-directory --approved file [--json] [--fail-on-added]\n\nExit codes: 0 completed; 1 unapproved findings or added evidence (requested gate); 2 invalid input or incomplete scan.\nBaseline is a candidate for human review, not automatic approval.\n';
function printChanges(delta) {
  console.log('Evidence added: '+delta.counts.added+' | Removed: '+delta.counts.removed+' | Unchanged: '+delta.unchanged);
  for(const f of delta.added)console.log('+ '+f.id+' '+JSON.stringify(f.path)+' ['+f.signal+']');
  for(const f of delta.removed)console.log('Removed '+f.id+' '+JSON.stringify(f.path)+' ['+f.signal+']');
}
function historyCommand(command,args) {
  const paths=[];let json=false,fail=false,approved;
  while(args.length) {
    const arg=args.shift();
    if(arg==='--json'&&!json)json=true;
    else if(arg==='--fail-on-added'&&!fail)fail=true;
    else if(command==='pr-check'&&arg==='--approved'&&!approved) {
      approved=args.shift();if(!approved||approved.startsWith('-'))throw Error('Missing approval inventory path');
    } else if(!arg.startsWith('-')&&paths.length<2)paths.push(arg);
    else throw Error('Invalid or duplicate argument');
  }
  if(paths.length!==2||command==='pr-check'&&!approved)throw Error('Missing input');
  if(command==='diff') {
    const delta=diffSnapshots(readJsonFile(paths[0]),readJsonFile(paths[1]));
    if(json)console.log(JSON.stringify(delta,null,2));else printChanges(delta);
    return fail&&delta.added.length?1:0;
  }
  const result=review(paths[0],paths[1],readJsonFile(approved,8*1024*1024),version);
  if(json)console.log(JSON.stringify(result,null,2));
  else {
    console.log('PR review: '+result.status+' | Unapproved evidence: '+result.approval.unapproved.length);
    if(result.changes)printChanges(result.changes);
    for(const f of result.approval.unapproved)console.log('Unapproved '+f.id+' '+JSON.stringify(f.path)+' ['+f.signal+']');
    for(const side of ['base','candidate'])for(const w of result.warnings[side])console.error(side+' '+w.code+' '+JSON.stringify(w.path));
  }
  if(result.status==='incomplete')return 2;
  return result.status==='unapproved'||fail&&result.changes.added.length?1:0;
}
function main(args) {
  if(!args.length||args.length===1&&['--help','-h','help'].includes(args[0])) {process.stdout.write(help);return 0;}
  const command=args.shift();
  if(['diff','pr-check'].includes(command))return historyCommand(command,args);
  if(!['scan','baseline','snapshot'].includes(command)) throw Error('Invalid command');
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
  const policy=approved?readJsonFile(approved,8*1024*1024):undefined;
  const report=scan(root);
  if(command==='snapshot') {
    console.log(JSON.stringify(snapshot(report,version),null,2));return 0;
  }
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
