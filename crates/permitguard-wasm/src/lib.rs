//! Zero-upload browser WASM interface for `permitguard-core`.
//! Exposes a zero-glue linear-memory C ABI (`pg_alloc`, `pg_free`, `pg_evaluate_json`,
//! `pg_run_demo`, `pg_decode_calldata`, `pg_last_len`) so ANY browser or `CSP: connect-src 'none'`
//! Web Worker can instantiate `permitguard_wasm.wasm` directly via `WebAssembly.instantiate(...)`
//! with zero external JS glue or bundler dependencies.

use permitguard_core::abi::decode_raw_calldata;
use permitguard_core::invariants::FirewallPolicy;
use permitguard_core::prefetch::CacheTier;
use permitguard_core::relay::EvmRelayPreference;
use permitguard_core::{
    demo_bybit_safe_hijack, demo_guarded_swap_allow, demo_permit2_batch_drain,
    demo_solana_clock_toctou, demo_tradertraitor_eip7702, evaluate_firewall, EvaluationRequest,
};
use std::alloc::{alloc, dealloc, Layout};
use std::sync::atomic::{AtomicUsize, Ordering};

static LAST_RESULT_LEN: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn pg_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let layout = Layout::from_size_align(len, 1).unwrap();
    unsafe { alloc(layout) }
}

#[no_mangle]
pub extern "C" fn pg_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let layout = Layout::from_size_align(len, 1).unwrap();
    unsafe { dealloc(ptr, layout) }
}

#[no_mangle]
pub extern "C" fn pg_last_len() -> usize {
    LAST_RESULT_LEN.load(Ordering::SeqCst)
}

fn return_string(s: String) -> *mut u8 {
    let bytes = s.into_bytes();
    let len = bytes.len();
    let ptr = pg_alloc(len);
    if !ptr.is_null() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        LAST_RESULT_LEN.store(len, Ordering::SeqCst);
    } else {
        LAST_RESULT_LEN.store(0, Ordering::SeqCst);
    }
    ptr
}

fn read_input_str(ptr: *const u8, len: usize) -> Result<String, String> {
    if ptr.is_null() || len == 0 {
        return Ok(String::new());
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(slice)
        .map(|s| s.to_string())
        .map_err(|e| format!("invalid UTF-8 input: {}", e))
}

/// Evaluates an `EvaluationRequest` JSON string inside real Rust WASM RAM.
#[no_mangle]
pub extern "C" fn pg_evaluate_json(ptr: *const u8, len: usize) -> *mut u8 {
    let out = match read_input_str(ptr, len)
        .and_then(|s| serde_json::from_str::<EvaluationRequest>(&s).map_err(|e| e.to_string()))
        .and_then(|req| evaluate_firewall(&req, CacheTier::IndexedDbWasm))
    {
        Ok(resp) => serde_json::to_string(&resp).unwrap_or_else(|e| format!(r#"{{"error":"{}"}}"#, e)),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    return_string(out)
}

#[derive(serde::Deserialize)]
struct DemoOptions {
    demo: String,
    #[serde(default)]
    policy: Option<FirewallPolicy>,
    #[serde(default)]
    relay_preference: Option<EvmRelayPreference>,
    #[serde(default)]
    pinned_block: Option<u64>,
}

/// Runs one of the 5 built-in demos with optional live policy/relay/block overrides in real Rust WASM.
#[no_mangle]
pub extern "C" fn pg_run_demo(ptr: *const u8, len: usize) -> *mut u8 {
    let out = match read_input_str(ptr, len) {
        Ok(raw) => {
            let (demo_name, policy_ov, relay_ov, block_ov) =
                if let Ok(opts) = serde_json::from_str::<DemoOptions>(&raw) {
                    (opts.demo, opts.policy, opts.relay_preference, opts.pinned_block)
                } else {
                    (raw.trim().to_string(), None, None, None)
                };

            let mut req = match demo_name.as_str() {
                "bybit" => demo_bybit_safe_hijack(),
                "eip7702" => demo_tradertraitor_eip7702(),
                "permit2" => demo_permit2_batch_drain(),
                "solana_clock" => demo_solana_clock_toctou(),
                "safe_allow" => demo_guarded_swap_allow(),
                _ => demo_bybit_safe_hijack(),
            };
            if let Some(p) = policy_ov {
                req.policy = p;
            }
            if let Some(r) = relay_ov {
                req.relay_preference = r;
            }
            if let Some(b) = block_ov {
                req.block_env.number = b;
            }
            match evaluate_firewall(&req, CacheTier::IndexedDbWasm) {
                Ok(resp) => serde_json::to_string(&resp)
                    .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string()),
                Err(e) => serde_json::json!({ "error": e }).to_string(),
            }
        }
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    return_string(out)
}

/// Decodes arbitrary raw EVM calldata hex via `permitguard-core::abi::decode_raw_calldata`.
#[no_mangle]
pub extern "C" fn pg_decode_calldata(ptr: *const u8, len: usize) -> *mut u8 {
    let out = match read_input_str(ptr, len).and_then(|hex_str| decode_raw_calldata(&hex_str)) {
        Ok(decoded) => serde_json::to_string(&decoded)
            .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string()),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    return_string(out)
}
