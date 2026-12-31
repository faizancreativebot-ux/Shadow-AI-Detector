// A bounded lexical reader for selected TOML dependency declarations and
// package tables. Not a general TOML parser or full syntax validator.
const punctuation=new Set(['[',']','{','}','=',',','.']);
function* tokens(text) {
  let i=0,count=0,line=1;
  while(i<text.length) {
    if(++count>400000)throw Error('toml-token-limit');
    const c=text[i];
    if(c===' '||c==='\t'||c==='\r'){i++;continue;}
    if(c==='\n'){yield {type:'newline',value:'\n',line};line++;i++;continue;}
    if(c==='#'){while(i<text.length&&text[i]!=='\n')i++;continue;}
    if(punctuation.has(c)){yield {type:c,value:c,line};i++;continue;}
    if(c==='"'||c==="'"){
      const start=i,at=line,triple=text.slice(i,i+3)===c.repeat(3);
      const delimiter=triple?c.repeat(3):c;
      i+=delimiter.length;
      let closed=false;
      while(i<text.length){
        if(text.startsWith(delimiter,i)){i+=delimiter.length;closed=true;break;}
        if(text[i]==='\n'){if(!triple)throw Error('toml-string-newline');line++;}
        if(c==='"'&&text[i]==='\\'){i++;if(text[i]==='\n')line++;}
        i++;
      }
      if(!closed)throw Error('toml-string-unclosed');
      const raw=text.slice(start,i);
      let value=null;
      if(!triple){
        if(c==="'")value=raw.slice(1,-1);
        else try{value=JSON.parse(raw);}catch{}
      }
      yield {type:'string',value,line:at};continue;
    }
    const start=i;
    while(i<text.length&&!punctuation.has(text[i])&&!/[\s#'"]/.test(text[i]))i++;
    if(i===start)throw Error('toml-token');
    yield {type:'bare',value:text.slice(start,i),line};
  }
}
function keyParts(list){
  const out=[];
  for(let i=0;i<list.length;i++){
    const t=list[i];
    if(i%2===0){if(!['bare','string'].includes(t.type)||typeof t.value!=='string'||!t.value)throw Error('toml-key');out.push(t.value);}
    else if(t.type!=='.')throw Error('toml-key');
  }
  if(!list.length||list.length%2===0)throw Error('toml-key');
  return out;
}
function statements(text) {
  const out=[];let current=[],stack=[];
  for(const t of tokens(text)){
    if(t.type==='newline'){
      if(!stack.length&&current.length){out.push(current);current=[];}
      continue;
    }
    if(t.type==='['||t.type==='{')stack.push(t.type);
    if(t.type===']'||t.type==='}'){
      if(stack.pop()!==(t.type===']'?'[':'{'))throw Error('toml-delimiter');
    }
    if(stack.length>64)throw Error('toml-depth');
    current.push(t);
  }
  if(stack.length)throw Error('toml-unclosed');
  if(current.length)out.push(current);
  return out;
}
function requirementName(value) {
  if(typeof value!=='string')throw Error('toml-dependency-string');
  const m=/^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?=\s*(?:\[|[<>=!~@;()]|$))/.exec(value);
  if(!m)throw Error('toml-dependency-name');
  return m[1];
}
function arrayNames(value,emit,allowInclude=false) {
  if(value[0]?.type!=='['||value.at(-1)?.type!==']')throw Error('toml-dependency-array');
  let index=1,expectValue=true;
  while(index<value.length-1){
    const t=value[index++];
    if(!expectValue){if(t.type!==',')throw Error('toml-dependency-separator');expectValue=true;continue;}
    if(t.type==='string')emit(requirementName(t.value),t.line);
    else if(allowInclude&&t.type==='{'){
      // PEP 735 include-group references are declarations, not package names.
      const k=value[index++],eq=value[index++],v=value[index++],close=value[index++];
      if(k?.value!=='include-group'||eq?.type!=='='||v?.type!=='string'||typeof v.value!=='string'||close?.type!=='}')throw Error('toml-dependency-group');
    }else throw Error('toml-dependency-entry');
    expectValue=false;
  }
}
export function tomlEvidence(type,text,emitPackage,emitServer) {
  let table=[],arrayTable=false;
  const seen=new Set();
  for(const statement of statements(text)){
    if(statement[0].type==='['){
      arrayTable=statement[1]?.type==='[';
      const offset=arrayTable?2:1;
      if(statement.length<=2*offset||statement.at(-1)?.type!==']'||arrayTable&&statement.at(-2)?.type!==']')throw Error('toml-header');
      table=keyParts(statement.slice(offset,-offset));
      if(type==='codex-toml'&&table[0]==='mcp_servers'&&table.length>=2&&!arrayTable){
        if(!seen.has(table[1])){seen.add(table[1]);emitServer(table[1],statement[0].line);}
      }
      continue;
    }
    const eq=statement.findIndex(t=>t.type==='=');
    if(eq<=0)throw Error('toml-assignment');
    const key=keyParts(statement.slice(0,eq)),value=statement.slice(eq+1);
    if(!value.length)throw Error('toml-value');
    const scope=table.join('.');
    const field=key.join('.');
    if(type==='python-lock-toml'){
      if(arrayTable&&scope==='package'&&field==='name'){
        if(value.length!==1||value[0].type!=='string'||typeof value[0].value!=='string')throw Error('toml-package-name');
        emitPackage(value[0].value,'lock:resolved-python',value[0].line);
      }
    }else if(type==='pyproject'){
      if((scope==='project'&&field==='dependencies')||(scope==='project.optional-dependencies'&&key.length===1)||(scope==='dependency-groups'&&key.length===1)){
        arrayNames(value,(name,line)=>emitPackage(name,'manifest:pyproject',line),scope==='dependency-groups');
      }else if((scope==='tool.poetry.dependencies'||scope==='tool.poetry.dev-dependencies'||/^tool\.poetry\.group\.[^.]+\.dependencies$/.test(scope))&&key.length===1){
        if(field!=='python')emitPackage(field,'manifest:poetry',statement[0].line);
      }
    }else if(type==='codex-toml'&&scope==='mcp_servers'&&key.length===1){
      if(value[0].type!=='{')throw Error('toml-server-shape');
      if(!seen.has(key[0])){seen.add(key[0]);emitServer(key[0],statement[0].line);}
    }
  }
}
