// Bounded input is enforced by the scanner. This is JSON plus comments and
// trailing commas, not JavaScript. Preserve strings and reject malformed JSON.
export function parseJsonc(text) {
  let cleaned='', quote=false;
  for(let i=0;i<text.length;i++) {
    const c=text[i],next=text[i+1];
    if(quote) {
      cleaned+=c;
      if(c==='\\' && i+1<text.length) cleaned+=text[++i];
      else if(c==='"') quote=false;
    } else if(c==='"') {quote=true;cleaned+=c;}
    else if(c==='/'&&next==='/') {
      cleaned+=' ';
      i+=2;while(i<text.length&&text[i]!=='\n'&&text[i]!=='\r')i++;
      if(i<text.length)cleaned+=text[i];
    } else if(c==='/'&&next==='*') {
      const end=text.indexOf('*/',i+2);
      if(end<0)throw Error('unterminated-comment');
      cleaned+=' ';i=end+1;
    } else cleaned+=c;
  }
  let out='',previous='';quote=false;
  for(let i=0;i<cleaned.length;i++) {
    const c=cleaned[i];
    if(quote) {
      out+=c;
      if(c==='\\'&&i+1<cleaned.length)out+=cleaned[++i];
      else if(c==='"'){quote=false;previous='"';}
    } else if(c==='"'){quote=true;out+=c;}
    else if(c===',') {
      let j=i+1;
      while(j<cleaned.length&&/\s/.test(cleaned[j]))j++;
      if((cleaned[j]==='}'||cleaned[j]===']')&&previous&&previous!==','&&previous!=='{'&&previous!=='[') {
        // Keep previous comma status so malformed consecutive commas cannot pass.
        previous=',';continue;
      }
      out+=c;previous=c;
    } else {out+=c;if(!/\s/.test(c))previous=c;}
  }
  return JSON.parse(out);
}
export const isRecord=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
export function record(v) {if(!isRecord(v))throw Error('invalid-json-shape');return v;}
// npm aliases and Deno npm: specifiers. Only return recognized package names
// downstream; never expose versions, URLs or other arbitrary values.
export function npmSpecifier(value) {
  if(typeof value!=='string'||!value.startsWith('npm:'))return undefined;
  const m=/^npm:((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)(?=@|\/|$)/.exec(value);
  return m?.[1];
}
export function lockPackageName(path) {
  const parts=path.split('/');
  const i=parts.lastIndexOf('node_modules');
  if(i<0)return undefined;
  const rest=parts.slice(i+1);
  if(rest.length===1&&!rest[0].startsWith('@'))return rest[0];
  if(rest.length===2&&rest[0].startsWith('@'))return rest.join('/');
}
// A lightweight source heuristic, not a parser. Keep string contents, mask
// ordinary JS comments while retaining newline positions for evidence.
export function maskJsComments(text) {
  const out=[];let quote='';
  for(let i=0;i<text.length;i++) {
    const c=text[i],n=text[i+1];
    if(quote) {
      out.push(c);
      if(c==='\\'&&i+1<text.length)out.push(text[++i]);
      else if(c===quote)quote='';
    } else if(c==='"'||c==="'"||c===String.fromCharCode(96)) {quote=c;out.push(c);}
    else if(c==='/'&&n==='/') {
      out.push(' ',' ');i+=2;
      while(i<text.length&&text[i]!=='\n'&&text[i]!=='\r'){out.push(' ');i++;}
      if(i<text.length)out.push(text[i]);
    } else if(c==='/'&&n==='*') {
      out.push(' ',' ');i+=2;
      while(i<text.length&&!(text[i]==='*'&&text[i+1]==='/')){out.push(text[i]==='\n'||text[i]==='\r'?text[i]:' ');i++;}
      if(i<text.length){out.push(' ',' ');i++;}
    } else out.push(c);
  }
  return out.join('');
}
