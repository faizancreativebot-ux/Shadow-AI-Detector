import {test} from 'node:test';
import assert from 'node:assert/strict';
import {endpointArgs,endpointCommand} from '../src/endpoint-cli.js';
test('endpoint CLI supports only explicit bounded options',()=>{
  assert.deepEqual(endpointArgs(['--events','--network','--minutes','15','--max-events','25','--process','Claude.exe','--json']),['-IncludeEvents','-IncludeNetwork','-Minutes','15','-MaxEvents','25','-ProcessName','Claude.exe']);
  for(const args of [['--process','*'],['--process','../app.exe'],['--minutes','0'],['--minutes','61'],['--max-events','2001'],['--events','--events'],['--unknown']])assert.throws(()=>endpointArgs(args));
});
test('non-Windows endpoint invocation fails explicitly',t=>{
  if(process.platform==='win32'){t.skip('Windows execution covered by actual CI smoke');return;}
  assert.equal(endpointCommand([]),2);
});
