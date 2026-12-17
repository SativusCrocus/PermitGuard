import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
const worker = readFileSync('web/sim-worker.js','utf8');
async function test(path) {
  let last;
  const self = { postMessage(m){ last=m } };
  runInNewContext(worker,{self,TextEncoder,TextDecoder,performance,WebAssembly});
  async function call(type,payload,wasmBytes) {
    await self.onmessage({data:{type,payload,wasmBytes}});
    assert.ok(last.ok,last.error);
    return last.data;
  }
  await call('INIT',null,readFileSync(path));
  const results=[];
  for (const demo of ['bybit','eip7702','solana_clock','safe_allow','permit2']) {
    const result = await call('RUN_DEMO',{demo});
    assert.equal(result.receipt.verdict,demo==='safe_allow'?'ALLOW':'BLOCK');
    assert.equal(result.redacted_receipt.redacted,true);
    assert.ok(result.svg_safety_card.includes('<svg'));
    results.push(result);
  }
  assert.equal(results.at(-1).receipt.blast_radius_out_usd,319400);
  const pinned=await call('RUN_DEMO',{demo:'permit2',pinned_block:12345});
  assert.equal(pinned.receipt.pinned_block_or_slot,12345);
  const decoded=await call('DECODE_CALLDATA','0x095ea7b3'+'1'.repeat(40).padStart(64,'0')+'f'.repeat(64));
  assert.match(decoded.signature,/approve/);
  return JSON.stringify([...results,pinned,decoded]);
}
const output=await test('web/permitguard_wasm.wasm');
if(process.argv[2]) assert.equal(output===await test(process.argv[2]),true);
console.log('Passed five verdicts, redaction flags, SVG output, Permit2 exposure, block override and ABI decoding.');
