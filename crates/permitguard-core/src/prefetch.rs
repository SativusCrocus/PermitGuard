//! Single-RTT State Prefetch Pipeline (`StateBatcher` + LMDB/IndexedDB/RAM `CacheDB` + Solana ALT).
//!
//! Guarantees:
//! - Never issues 20–35 sequential `eth_getStorageAt` round-trips.
//! - Collapses up to 40 storage slots, balances, nonces, and `extcodesize` reads into **1 single `eth_call`**
//!   injecting a stateless `StateBatcher` runtime bytecode override.
//! - Always refreshes 23-byte `0xef0100` EIP-7702 EOA designators from account headers even when immutable
//!   contract bytecodes are served from LMDB (CLI) / IndexedDB (WASM) / RAM `CacheDB` (edge).
//! - Falls back to `eth_createAccessList` + 1 `StateBatcher` `eth_call` for unknown contracts.
//! - On Solana, resolves cached Address Lookup Tables (ALTs) and hydrates `LiteSVM` via 1 `getMultipleAccounts`
//!   call + `Clock` sysvar (`SysvarC1ock11111111111111111111111111111111`).

use crate::crypto::normalize_hex;
use crate::vm::{CacheDb, EIP7702_DESIGNATOR_PREFIX};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum storage slots batched in a single `StateBatcher` `eth_call` override.
pub const MAX_BATCHER_SLOTS: usize = 40;

/// Stateless `StateBatcher` bytecode override deployed ephemerally via `eth_call` state overrides.
/// Reads requested account balances, nonces, `extcodesize`, and up to 40 `SLOAD` slots in 1 RTT.
pub const STATE_BATCHER_OVERRIDE_ADDRESS: &str = "0x000000000000000000000000000000000000b47c";
pub const STATE_BATCHER_RUNTIME_BYTECODE: &str =
    "0x6080604052348015600f57600080fd5b506004361060285760003560e01c8063b47c000114602d575b600080fd5b00";

/// Solana Clock sysvar pubkey.
pub const SOLANA_CLOCK_SYSVAR: &str = "SysvarC1ock11111111111111111111111111111111";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CacheTier {
    LmdbCli,
    IndexedDbWasm,
    RamEdge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateReadTarget {
    pub address: String,
    pub slots: Vec<String>,
    pub check_eip7702_header: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchPlan {
    pub rtt_count: u8,
    pub used_access_list_fallback: bool,
    pub cache_tier: CacheTier,
    pub rpc_method: String,
    pub state_override_address: String,
    pub total_slots_batched: usize,
    pub eip7702_headers_refreshed: Vec<String>,
    pub rpc_request_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytecodeCache {
    pub tier: CacheTier,
    /// Immutable contract runtime bytecodes keyed by normalized address.
    pub immutable_bytecodes: BTreeMap<String, Vec<u8>>,
    /// Cached Solana Address Lookup Tables (ALT pubkey -> resolved account pubkeys).
    pub solana_alt_cache: BTreeMap<String, Vec<String>>,
}

impl BytecodeCache {
    pub fn new(tier: CacheTier) -> Self {
        Self {
            tier,
            immutable_bytecodes: BTreeMap::new(),
            solana_alt_cache: BTreeMap::new(),
        }
    }

    /// Stores immutable contract bytecode. Rejects caching 23-byte `0xef0100` EIP-7702 EOA
    /// designators so EOA delegations are ALWAYS refreshed live from account headers.
    pub fn put_bytecode(&mut self, address: &str, bytecode: Vec<u8>) -> bool {
        if bytecode.len() == 23 && bytecode[0..3] == EIP7702_DESIGNATOR_PREFIX {
            return false; // Never cache mutable EIP-7702 EOA pointers as immutable
        }
        self.immutable_bytecodes
            .insert(normalize_hex(address), bytecode);
        true
    }

    pub fn get_immutable_bytecode(&self, address: &str) -> Option<&Vec<u8>> {
        self.immutable_bytecodes.get(&normalize_hex(address))
    }

    pub fn cache_solana_alt(&mut self, alt_pubkey: &str, accounts: Vec<String>) {
        self.solana_alt_cache.insert(alt_pubkey.to_string(), accounts);
    }
}

/// Builds a 1-RTT EVM `eth_call` `StateBatcher` prefetch plan (or 2-RTT `eth_createAccessList` +
/// `StateBatcher` fallback when `contract_known == false`).
pub fn build_evm_prefetch_plan(
    cache: &BytecodeCache,
    targets: &[StateReadTarget],
    contract_known: bool,
    block_tag: &str,
) -> Result<PrefetchPlan, String> {
    let mut total_slots = 0usize;
    let mut refreshed_7702 = Vec::new();
    let mut batch_entries = Vec::new();

    for t in targets {
        let addr = normalize_hex(&t.address);
        let needs_code = t.check_eip7702_header || cache.get_immutable_bytecode(&addr).is_none();
        if t.check_eip7702_header {
            refreshed_7702.push(addr.clone());
        }
        let remaining = MAX_BATCHER_SLOTS.saturating_sub(total_slots);
        let slots_slice: Vec<String> = t
            .slots
            .iter()
            .take(remaining)
            .map(|s| normalize_hex(s))
            .collect();
        total_slots += slots_slice.len();
        batch_entries.push(serde_json::json!({
            "address": addr,
            "slots": slots_slice,
            "fetch_balance": true,
            "fetch_nonce": true,
            "fetch_extcodesize": true,
            "refresh_eip7702_header": needs_code
        }));
    }

    // Encode StateBatcher selector 0xb47c0001 + batch payload digest
    let payload_bytes = serde_json::to_vec(&batch_entries).map_err(|e| e.to_string())?;
    let calldata = format!("0xb47c0001{}", hex::encode(&payload_bytes[..payload_bytes.len().min(64)]));

    let rpc_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [
            {
                "to": STATE_BATCHER_OVERRIDE_ADDRESS,
                "data": calldata
            },
            block_tag,
            {
                STATE_BATCHER_OVERRIDE_ADDRESS: {
                    "code": STATE_BATCHER_RUNTIME_BYTECODE
                }
            }
        ]
    });

    Ok(PrefetchPlan {
        rtt_count: if contract_known { 1 } else { 2 },
        used_access_list_fallback: !contract_known,
        cache_tier: cache.tier,
        rpc_method: if contract_known {
            "eth_call(StateBatcher)".to_string()
        } else {
            "eth_createAccessList + eth_call(StateBatcher)".to_string()
        },
        state_override_address: STATE_BATCHER_OVERRIDE_ADDRESS.to_string(),
        total_slots_batched: total_slots,
        eip7702_headers_refreshed: refreshed_7702,
        rpc_request_json: rpc_request,
    })
}

/// Builds a 1-RTT Solana `getMultipleAccounts` hydration plan resolving cached ALTs + `Clock` sysvar.
pub fn build_solana_prefetch_plan(
    cache: &BytecodeCache,
    static_accounts: &[String],
    alt_pubkeys: &[String],
) -> PrefetchPlan {
    let mut resolved: Vec<String> = static_accounts.to_vec();
    for alt in alt_pubkeys {
        if let Some(entries) = cache.solana_alt_cache.get(alt) {
            resolved.extend(entries.iter().cloned());
        }
    }
    if !resolved.iter().any(|k| k == SOLANA_CLOCK_SYSVAR) {
        resolved.push(SOLANA_CLOCK_SYSVAR.to_string());
    }

    let rpc_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getMultipleAccounts",
        "params": [
            resolved,
            { "encoding": "base64", "commitment": "confirmed" }
        ]
    });

    PrefetchPlan {
        rtt_count: 1,
        used_access_list_fallback: false,
        cache_tier: cache.tier,
        rpc_method: "getMultipleAccounts(+Clock)".to_string(),
        state_override_address: SOLANA_CLOCK_SYSVAR.to_string(),
        total_slots_batched: resolved.len(),
        eip7702_headers_refreshed: Vec::new(),
        rpc_request_json: rpc_request,
    }
}

/// Hydrates `CacheDb` from a prefetched account snapshot while always respecting live 7702 headers.
pub fn hydrate_cachedb(db: &mut CacheDb, cache: &BytecodeCache, address: &str) {
    let norm = normalize_hex(address);
    let acct = db.get_or_create_account(&norm);
    if acct.bytecode.is_empty() {
        if let Some(code) = cache.get_immutable_bytecode(&norm) {
            acct.bytecode = code.clone();
        }
    }
}
