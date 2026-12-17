/**
 * PermitGuard Zero-Upload Simulation Worker (Real Rust WASM)
 * Served with `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'`
 * Instantiates `permitguard_wasm.wasm` in local RAM with zero external imports and zero network egress.
 */

let wasmExports = null;
const enc = new TextEncoder();
const dec = new TextDecoder();

function callWasm(fn, payloadStr) {
  const { memory, pg_alloc, pg_free, pg_last_len } = wasmExports;
  const bytes = enc.encode(payloadStr);
  const ptr = pg_alloc(bytes.length);
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  const t0 = performance.now();
  const outPtr = fn(ptr, bytes.length);
  const elapsedMs = Number((performance.now() - t0).toFixed(3));
  const outLen = pg_last_len();
  const outStr = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  pg_free(ptr, bytes.length);
  pg_free(outPtr, outLen);
  return { elapsedMs, data: JSON.parse(outStr) };
}

self.onmessage = async (ev) => {
  const { id, type, wasmBytes, payload } = ev.data || {};
  try {
    if (type === "INIT" && wasmBytes) {
      const { instance } = await WebAssembly.instantiate(wasmBytes, {});
      wasmExports = instance.exports;
      self.postMessage({ id, ok: true, type: "READY" });
      return;
    }
    if (!wasmExports) throw new Error("WASM engine not initialized");

    if (type === "RUN_DEMO") {
      const res = callWasm(wasmExports.pg_run_demo, JSON.stringify(payload));
      self.postMessage({ id, ok: true, ...res });
    } else if (type === "EVALUATE_JSON") {
      const res = callWasm(wasmExports.pg_evaluate_json, typeof payload === "string" ? payload : JSON.stringify(payload));
      self.postMessage({ id, ok: true, ...res });
    } else if (type === "DECODE_CALLDATA") {
      const res = callWasm(wasmExports.pg_decode_calldata, String(payload || "0x"));
      self.postMessage({ id, ok: true, ...res });
    }
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
