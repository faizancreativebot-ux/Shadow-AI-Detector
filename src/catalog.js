// Explicit, reviewable catalog. IDs are stable across scanner runs.
// No package registry lookup, model inference or execution of scanned code.
const entries = [
  ['openai', 'provider-sdk', ['openai','@ai-sdk/openai'], ['openai']],
  ['anthropic', 'provider-sdk', ['@anthropic-ai/sdk','@ai-sdk/anthropic'], ['anthropic']],
  ['google-genai', 'provider-sdk', ['@google/genai','@google/generative-ai','@ai-sdk/google'], ['google-genai','google-generativeai']],
  ['azure-openai', 'provider-sdk', ['@azure/openai','@ai-sdk/azure'], []],
  ['aws-bedrock', 'provider-sdk', ['@aws-sdk/client-bedrock-runtime','@ai-sdk/amazon-bedrock'], []],
  ['mistral', 'provider-sdk', ['@mistralai/mistralai','@ai-sdk/mistral'], ['mistralai']],
  ['cohere', 'provider-sdk', ['cohere-ai','@ai-sdk/cohere'], ['cohere']],
  ['groq', 'provider-sdk', ['groq-sdk','@ai-sdk/groq'], ['groq']],
  ['ollama', 'provider-sdk', ['ollama','ollama-ai-provider'], ['ollama']],
  ['huggingface', 'provider-sdk', ['@huggingface/inference','@huggingface/transformers'], ['huggingface-hub','transformers']],
  ['langchain','framework',['langchain','@langchain/core','@langchain/openai','@langchain/community','@langchain/anthropic'],['langchain','langchain-core','langchain-openai','langchain-community','langchain-anthropic']],
  ['langgraph','framework',['@langchain/langgraph'],['langgraph']],
  ['vercel-ai','framework',['ai'],[]],
  ['openai-agents','framework',['@openai/agents'],['openai-agents']],
  ['crewai','framework',[],['crewai']],
  ['autogen','framework',[],['autogen-agentchat','autogen-core','pyautogen']],
  ['llamaindex','framework',['llamaindex'],['llama-index','llama-index-core']],
  ['pydantic-ai','framework',[],['pydantic-ai']],
  ['semantic-kernel','framework',[],['semantic-kernel']],
  ['litellm','framework',[],['litellm']],
  ['dspy','framework',[],['dspy']],
  ['instructor','framework',[],['instructor']],
  ['openrouter','provider-sdk',['@openrouter/ai-sdk-provider'],[]],
  ['mcp','protocol',['@modelcontextprotocol/sdk','@modelcontextprotocol/client','@modelcontextprotocol/core','@modelcontextprotocol/server'],['mcp','fastmcp']]
];
export const npm = new Map(), python = new Map();
export const normalizePython = name => name.toLowerCase().replace(/[-_.]+/g,'-');
for (const [family,kind,js,py] of entries) {
  for (const name of js) npm.set(name, {id:'npm:'+name,kind,family});
  for (const name of py) python.set(normalizePython(name),{id:'python:'+normalizePython(name),kind,family});
}
// Import module names that differ from their distribution names.
const aliases = {
  'google.genai':'google-genai','google.generativeai':'google-generativeai',
  'huggingface_hub':'huggingface-hub','agents':'openai-agents',
  'llama_index':'llama-index','autogen_agentchat':'autogen-agentchat',
  'autogen_core':'autogen-core','autogen':'pyautogen'
};
export function pythonImport(name) {
  // Longest prefix first, so submodules resolve to the intended package.
  const parts=name.split('.');
  while(parts.length) {
    const candidate=parts.join('.');
    const key=normalizePython(Object.hasOwn(aliases,candidate)?aliases[candidate]:candidate);
    if(python.has(key)) return python.get(key);
    parts.pop();
  }
}
export function npmImport(name) {
  const parts=name.split('/');
  const key=parts[0].startsWith('@')?parts.slice(0,2).join('/'):parts[0];
  return npm.get(key);
}
const endpointHosts = new Map([
  ['openai','api.openai.com'],['anthropic','api.anthropic.com'],
  ['google-genai','generativelanguage.googleapis.com'],
  ['mistral','api.mistral.ai'],['cohere','api.cohere.com'],
  ['groq','api.groq.com'],['huggingface','router.huggingface.co'],
  ['openrouter','openrouter.ai'],['deepseek','api.deepseek.com']
].map(([family,host])=>[host,{id:'endpoint:'+host,kind:'provider-endpoint',family}]));
// This is literal evidence detection, never a network request or URL authorization.
// Parse complete candidate URLs and compare their actual hostname exactly.
export function* endpointEvidence(line) {
  for(const match of line.matchAll(/\bhttps:\/\/[^\s"'<>`]+/gi)) {
    let url;try{url=new URL(match[0]);}catch{continue;}
    if(url.protocol!=='https:'||url.username||url.password||url.port)continue;
    const asset=endpointHosts.get(url.hostname);
    if(asset)yield asset;
  }
}
export const models = [
  ['openai','gpt-4o-mini'],['openai','gpt-4o'],['openai','gpt-5'],['openai','gpt-6.3-astra'],['openai','gpt-4.1'],['openai','gpt-4.1-mini'],
  ['anthropic','claude-sonnet-4-6'],['anthropic','claude-sonnet-4-5'],['anthropic','claude-opus-4-6'],
  ['google-genai','gemini-2.5-pro'],['google-genai','gemini-2.5-flash'],
  ['deepseek','deepseek-chat'],['deepseek','deepseek-reasoner']
].map(([family,name])=>({id:'model:'+name,kind:'model-reference',family,
  pattern:new RegExp('(?:\\b(?:model(?:_name)?|DEFAULT_MODEL)\\b|["\\x27]model(?:_name)?["\\x27])\\s*[:=]\\s*["\\x27]'+name.replaceAll('.','\\.')+'["\\x27]')}));
