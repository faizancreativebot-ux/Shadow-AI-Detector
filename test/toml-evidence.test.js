import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {scan} from '../src/scanner.js';
function fixture(t){
  const root=mkdtempSync(join(tmpdir(),'shadow-toml-'));t.after(()=>rmSync(root,{recursive:true,force:true}));
  return {root,put:(name,text)=>{const p=join(root,name);mkdirSync(dirname(p),{recursive:true});writeFileSync(p,text);}};
}
test('PEP 621 and dependency groups, optional and Poetry declarations',t=>{
  const {root,put}=fixture(t);
  put('pyproject.toml',[
    '[project]', 'dependencies = [', '"openai>=1", # comment', "'anthropic[foo]>=1',", ']',
    '[project.optional-dependencies]', 'extra = ["langchain_openai>=1"]',
    '[dependency-groups]', 'dev = [{include-group="extra"}, "dspy"]',
    '[tool.poetry.group.test.dependencies]', 'crewai = {version="1"}',
    '[tool.poetry.dependencies]', '"pydantic-ai" = "^1"','python = "^3.12"'
  ].join('\n'));
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.deepEqual(r.findings.map(f=>f.id),['python:anthropic','python:crewai','python:dspy','python:langchain-openai','python:openai','python:pydantic-ai']);
});
test('lock tables and multiline strings do not confuse names',t=>{
  const {root,put}=fixture(t);
  put('uv.lock','version=1\n[[package]]\nname="openai"\nversion="PRIVATE"\nsource={registry="https://private.test"}\ndependencies=[{name="unrelated"}]\n[[package]]\nname="anthropic"\n');
  put('poetry.lock','[[package]]\nname="langchain_openai"\ndescription="""fake\n[[package]]\nname="groq"\n"""\n');
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.deepEqual(r.findings.map(f=>f.id),['python:anthropic','python:langchain-openai','python:openai']);assert.ok(!JSON.stringify(r).includes('PRIVATE'));
});
test('Codex MCP tables and inline server map are pseudonymous',t=>{
  const {root,put}=fixture(t);
  put('.codex/config.toml','[mcp_servers."private-name"]\ncommand="secret-command"\n[mcp_servers."private-name".env]\nKEY="SECRET"\n[mcp_servers]\nother={url="https://private.test"}\n');
  const r=scan(root);assert.equal(r.coverage.complete,true);assert.equal(r.findings.length,2);assert.ok(r.findings.every(f=>f.id.startsWith('mcp-server:')));assert.ok(!JSON.stringify(r).includes('private-name'));
});
test('malformed selected TOML arrays cause incomplete scan',t=>{
  const {root,put}=fixture(t);
  for(const content of ['[project]\ndependencies=["openai" "anthropic"]','[project]\ndependencies="openai"','[project]\ndependencies=[123]','[project]\ndependencies=["openai"']){
    put('pyproject.toml',content);assert.equal(scan(root).coverage.complete,false,content);
  }
});
